## Falcon-512 and Falcon-1024 (the scheme behind FN-DSA, FIPS 206): lattice
## signatures over NTRU lattices with short signatures, 652 bytes on average for
## degree 512.
##
## This is Falcon as in the round 3 submission (https://falcon-sign.info).
## NIST's draft FIPS 206 adds a context string, a pre-hash variant and a different hash-to-point
## domain, so signatures and keys here are not FN-DSA signatures.
##
## Verification works on public data and uses plain arithmetic. Signing uses
## the integer floating point of `falcon_fpr`, so its operations do not depend
## on secret values. Key generation is not free of
## secret-dependent branches (see `falcon_keygen`).

import ./[keccak, entropy]
import ./falcon_fpr as fp
import ./falcon_fft
import ./falcon_modq
import ./falcon_keygen
import ./wipe

type
  FalconParams* = object
    name*: string
    logn: int
    bound: uint64

  FalconError* = object of CatchableError

const
  Falcon512* = FalconParams(name: "Falcon-512", logn: 9, bound: 34034726)
  Falcon1024* = FalconParams(name: "Falcon-1024", logn: 10, bound: 70265242)

  # The bounds are the squared norms the reference accepts for (s1, s2).
  nonceBytes = 40

func degree(p: FalconParams): int = 1 shl p.logn

func publicKeyBytes*(p: FalconParams): int = 1 + (p.degree * 14 + 7) div 8

func signatureMaxBytes*(p: FalconParams): int = (if p.logn == 9: 752 else: 1462)

func decodePublicKey(p: FalconParams, pk: openArray[byte]): seq[uint32] =
  ## 14 bits per coefficient, big endian; empty when malformed.
  let n = p.degree
  if pk.len != p.publicKeyBytes or pk[0] != byte(p.logn): return
  var acc = 0'u32
  var accLen = 0
  var pos = 1
  var h = newSeq[uint32](n)
  var u = 0
  while u < n:
    acc = (acc shl 8) or uint32(pk[pos])
    inc pos
    accLen += 8
    if accLen >= 14:
      accLen -= 14
      let w = (acc shr accLen) and 0x3fff
      if w >= q: return
      h[u] = w
      inc u
  if (acc and ((1'u32 shl accLen) - 1)) != 0: return
  h

func decodeSignature(p: FalconParams, data: openArray[byte]): seq[int32] =
  ## Compressed signature polynomial: sign and seven low bits, then the high
  ## part of the magnitude in unary. Empty when malformed or when bytes remain.
  let n = p.degree
  var acc = 0'u32
  var accLen = 0
  var v = 0
  var s2 = newSeq[int32](n)
  for u in 0 ..< n:
    if v >= data.len: return
    acc = (acc shl 8) or uint32(data[v])
    inc v
    let b = acc shr accLen
    let sign = (b and 128) != 0
    var m = int32(b and 127)
    while true:
      if accLen == 0:
        if v >= data.len: return
        acc = (acc shl 8) or uint32(data[v])
        inc v
        accLen = 8
      dec accLen
      if ((acc shr accLen) and 1) != 0: break
      m += 128
      if m > 2047: return
    if sign and m == 0: return
    s2[u] = if sign: -m else: m
  if (acc and ((1'u32 shl accLen) - 1)) != 0: return
  if v != data.len: return
  s2

func hashToPoint(p: FalconParams, nonce, message: openArray[byte]): seq[uint32] =
  ## Rejection sampling of 16-bit big-endian words below 5q from SHAKE256.
  var xof = initShake256()
  xof.absorb(nonce)
  xof.absorb(message)
  let n = p.degree
  result = newSeq[uint32](n)
  var got = 0
  var word: array[2, byte]
  while got < n:
    xof.squeeze(word)
    let w = (uint32(word[0]) shl 8) or uint32(word[1])
    if w < 5 * q:
      result[got] = w mod q
      inc got

func verifyRaw(p: FalconParams, c: seq[uint32], s2: seq[int32], h: seq[uint32]): bool =
  ## s1 = c - s2 h modulo q and x^n + 1, centered; valid when (s1, s2) is short.
  var s2q = newSeq[uint32](p.degree)
  for i in 0 ..< p.degree: s2q[i] = uint32(s2[i] + int32(q)) mod q
  let sh = mulNegacyclic(s2q, h, p.logn)
  var norm = 0'u64
  for i in 0 ..< p.degree:
    var s1 = int64(c[i]) - int64(sh[i])
    if s1 > int64(q div 2): s1 -= int64(q)
    if s1 < -int64(q div 2): s1 += int64(q)
    norm += uint64(s1 * s1) + uint64(int64(s2[i]) * int64(s2[i]))
  norm <= p.bound

func verify*(p: FalconParams, publicKey, message, signature: openArray[byte]): bool =
  ## True when `signature` (header byte, 40-byte nonce, compressed s2) is valid
  ## for `message` under `publicKey`. False for any malformed input.
  if signature.len < 1 + nonceBytes + 1 or signature.len > p.signatureMaxBytes: return false
  if signature[0] != byte(0x30 + p.logn): return false
  let h = decodePublicKey(p, publicKey)
  if h.len == 0: return false
  let s2 = decodeSignature(p, signature.toOpenArray(1 + nonceBytes, signature.high))
  if s2.len == 0: return false
  verifyRaw(p, hashToPoint(p, signature.toOpenArray(1, nonceBytes), message), s2, h)

func secretKeyBytes*(p: FalconParams): int = (if p.logn == 9: 1281 else: 2305)

const
  maxFgBits = [0, 8, 8, 8, 8, 8, 7, 7, 6, 6, 5]
  maxBigFgBits = [0, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8]
  maxSigningAttempts = 1000

func trimI8Decode(x: var seq[int8], bits: int, data: openArray[byte], pos: var int): bool =
  ## Signed fixed-width coefficients, big endian, most negative value forbidden.
  let n = x.len
  let inLen = (n * bits + 7) div 8
  if pos + inLen > data.len: return false
  let mask1 = (1'u32 shl bits) - 1
  let mask2 = 1'u32 shl (bits - 1)
  var acc = 0'u32
  var accLen = 0
  var u = 0
  var at = pos
  while u < n:
    acc = (acc shl 8) or uint32(data[at])
    inc at
    accLen += 8
    while accLen >= bits and u < n:
      accLen -= bits
      var w = (acc shr accLen) and mask1
      w = w or (0'u32 - (w and mask2))
      if w == 0'u32 - mask2: return false
      x[u] = int8(cast[int32](w))
      inc u
  if (acc and ((1'u32 shl accLen) - 1)) != 0: return false
  pos += inLen
  true

func compEncode(x: seq[int16]): seq[byte] =
  ## The inverse of `decodeSignature`; empty when a coefficient is out of range.
  for v in x:
    if v < -2047 or v > 2047: return
  var acc = 0'u32
  var accLen = 0
  for v in x:
    acc = acc shl 1
    var t = int32(v)
    if t < 0:
      t = -t
      acc = acc or 1
    var w = uint32(t)
    acc = acc shl 7
    acc = acc or (w and 127)
    w = w shr 7
    accLen += 8
    acc = acc shl (w + 1)
    acc = acc or 1
    accLen += int(w) + 1
    while accLen >= 8:
      accLen -= 8
      result.add byte(acc shr accLen)
  if accLen > 0: result.add byte(acc shl (8 - accLen))

func completePrivate(f, g, bigF: seq[int8], logn: int): seq[int8] =
  ## G = g F / f modulo q, which for a valid key is the exact G of the NTRU
  ## equation f G - g F = q. Empty when f is not invertible or G is too large.
  let n = 1 shl logn
  func conv(v: int8): uint32 = (uint32(int32(v)) + q) mod q
  var gq = newSeq[uint32](n)
  var fq = newSeq[uint32](n)
  var bq = newSeq[uint32](n)
  for i in 0 ..< n:
    gq[i] = conv(g[i])
    fq[i] = conv(f[i])
    bq[i] = conv(bigF[i])
  var tg = toNtt(gq, logn)
  var tb = toNtt(bq, logn)
  var tf = toNtt(fq, logn)
  for i in 0 ..< n:
    if tf[i] == 0: return
    tg[i] = tg[i] * tb[i] mod q * inverse(tf[i]) mod q
  let gg = fromNtt(tg, logn)
  result = newSeq[int8](n)
  for i in 0 ..< n:
    var w = int32(gg[i])
    if w > int32(q div 2): w -= int32(q)
    if w < -127 or w > 127: return @[]
    result[i] = int8(w)
  wipe(gq)
  wipe(fq)
  wipe(bq)
  wipe(tg)
  wipe(tb)
  wipe(tf)

type
  Prng = object
    key: array[12, uint32]
    counter: uint64
    buf: array[512, byte]
    pos: int

  Sampler = object
    prng: Prng
    sigmaMin: Fpr

func rotl32(x: uint32, n: int): uint32 {.inline.} = (x shl n) or (x shr (32 - n))

func refill(p: var Prng) =
  ## Eight ChaCha20 blocks with consecutive counters, their words interleaved:
  ## word v of block u lands at byte 32 v + 4 u.
  const cw = [0x61707865'u32, 0x3320646e'u32, 0x79622d32'u32, 0x6b206574'u32]
  var cc = p.counter
  for u in 0 ..< 8:
    var st: array[16, uint32]
    for i in 0 ..< 4: st[i] = cw[i]
    for i in 0 ..< 12: st[4 + i] = p.key[i]
    st[14] = st[14] xor uint32(cc)
    st[15] = st[15] xor uint32(cc shr 32)
    template qr(a, b, c, d: int) =
      st[a] += st[b]; st[d] = rotl32(st[d] xor st[a], 16)
      st[c] += st[d]; st[b] = rotl32(st[b] xor st[c], 12)
      st[a] += st[b]; st[d] = rotl32(st[d] xor st[a], 8)
      st[c] += st[d]; st[b] = rotl32(st[b] xor st[c], 7)
    for _ in 0 ..< 10:
      qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
      qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    for v in 0 ..< 4: st[v] += cw[v]
    for v in 4 ..< 14: st[v] += p.key[v - 4]
    st[14] += p.key[10] xor uint32(cc)
    st[15] += p.key[11] xor uint32(cc shr 32)
    inc cc
    for v in 0 ..< 16:
      for k in 0 ..< 4:
        p.buf[u * 4 + v * 32 + k] = byte(st[v] shr (8 * k))
  p.counter = cc
  p.pos = 0

proc initPrng(rng: var Sponge): Prng =
  var tmp: array[56, byte]
  rng.squeeze(tmp)
  var w: array[14, uint32]
  for i in 0 ..< 14:
    w[i] = uint32(tmp[4 * i]) or (uint32(tmp[4 * i + 1]) shl 8) or
      (uint32(tmp[4 * i + 2]) shl 16) or (uint32(tmp[4 * i + 3]) shl 24)
  for i in 0 ..< 12: result.key[i] = w[i]
  result.counter = uint64(w[12]) + (uint64(w[13]) shl 32)
  refill(result)

func u64(p: var Prng): uint64 =
  if p.pos >= 512 - 9: refill(p)
  for k in 0 ..< 8: result = result or (uint64(p.buf[p.pos + k]) shl (8 * k))
  p.pos += 8

func u8(p: var Prng): uint32 =
  result = uint32(p.buf[p.pos])
  inc p.pos
  if p.pos == 512: refill(p)

func gaussian0(p: var Prng): int =
  ## Half Gaussian of standard deviation 2 by comparing 72 random bits with a
  ## cumulative table, without branches on the value drawn.
  const dist = [10745844'u32, 3068844, 3741698, 5559083, 1580863, 8248194,
    2260429, 13669192, 2736639, 708981, 4421575, 10046180, 169348, 7122675,
    4136815, 30538, 13063405, 7650655, 4132, 14505003, 7826148, 417, 16768101,
    11363290, 31, 8444042, 8086568, 1, 12844466, 265321, 0, 1232676, 13644283,
    0, 38047, 9111839, 0, 870, 6138264, 0, 14, 12545723, 0, 0, 3104126, 0, 0,
    28824, 0, 0, 198, 0, 0, 1]
  let lo = p.u64()
  let hi = p.u8()
  let v0 = uint32(lo) and 0xFFFFFF
  let v1 = uint32(lo shr 24) and 0xFFFFFF
  let v2 = uint32(lo shr 48) or (hi shl 16)
  for u in countup(0, dist.len - 1, 3):
    let w0 = dist[u + 2]
    let w1 = dist[u + 1]
    let w2 = dist[u]
    var cc = (v0 - w0) shr 31
    cc = (v1 - w1 - cc) shr 31
    cc = (v2 - w2 - cc) shr 31
    result += int(cc)

func berExp(p: var Prng, x, ccs: Fpr): bool =
  ## Bernoulli sample with probability ccs * exp(-x).
  var s = int(fp.trunc(fp.mul(x, fp.invLog2)))
  let r = fp.sub(x, fp.mul(fp.fromInt(int64(s)), fp.log2))
  var sw = uint32(s)
  sw = sw xor ((sw xor 63) and (0'u32 - ((63'u32 - sw) shr 31)))
  s = int(sw)
  let z = ((fp.expmP63(r, ccs) shl 1) - 1) shr uint64(s)
  var i = 64
  var w: uint32
  while true:
    i -= 8
    w = p.u8() - (uint32(z shr uint64(i)) and 0xFF)
    if w != 0 or i <= 0: break
  (w shr 31) == 1

func sampleZ(sm: var Sampler, mu, isigma: Fpr): int =
  ## Integer sample from the discrete Gaussian of center mu and standard
  ## deviation 1 / isigma.
  let s = int(fp.floor(mu))
  let r = fp.sub(mu, fp.fromInt(int64(s)))
  let dss = fp.half(fp.sqr(isigma))
  let ccs = fp.mul(isigma, sm.sigmaMin)
  while true:
    let z0 = sm.prng.gaussian0()
    let b = int(sm.prng.u8() and 1)
    let z = b + ((b shl 1) - 1) * z0
    var x = fp.mul(fp.sqr(fp.sub(fp.fromInt(int64(z)), r)), dss)
    x = fp.sub(x, fp.mul(fp.fromInt(int64(z0 * z0)), fp.inv2SqrSigma0))
    if sm.prng.berExp(x, ccs): return s + z

proc ffSampling(sm: var Sampler, t0, t1: var seq[Fpr], g00in, g01in, g11in: seq[Fpr],
                origLogn, logn: int) =
  ## Fast Fourier sampling of a point near (t0, t1) over the lattice given by
  ## the Gram matrix (g00, g01, g11), recursing on the LDL decomposition. The
  ## result replaces t0 and t1.
  if logn == 0:
    let leaf = fp.mul(fp.sqrt(g00in[0]), fp.invSigma[origLogn])
    t0[0] = fp.fromInt(int64(sm.sampleZ(t0[0], leaf)))
    t1[0] = fp.fromInt(int64(sm.sampleZ(t1[0], leaf)))
    return
  let n = 1 shl logn
  let hn = n shr 1
  let g00 = g00in
  var g01 = g01in
  var g11 = g11in
  polyLdlFft(g00, g01, g11, logn)
  var d00a = newSeq[Fpr](hn)
  var d00b = newSeq[Fpr](hn)
  var d11a = newSeq[Fpr](hn)
  var d11b = newSeq[Fpr](hn)
  polySplitFft(d00a, d00b, g00, logn)
  polySplitFft(d11a, d11b, g11, logn)
  var z1a = newSeq[Fpr](hn)
  var z1b = newSeq[Fpr](hn)
  polySplitFft(z1a, z1b, t1, logn)
  sm.ffSampling(z1a, z1b, d11a, d11b, d11a, origLogn, logn - 1)
  var merged = newSeq[Fpr](n)
  polyMergeFft(merged, z1a, z1b, logn)
  var diff = t1
  polySub(diff, merged, logn)
  t1 = merged
  polyMulFft(g01, diff, logn)
  polyAdd(t0, g01, logn)
  var z0a = newSeq[Fpr](hn)
  var z0b = newSeq[Fpr](hn)
  polySplitFft(z0a, z0b, t0, logn)
  sm.ffSampling(z0a, z0b, d00a, d00b, d00a, origLogn, logn - 1)
  polyMergeFft(t0, z0a, z0b, logn)

func smallToFpr(x: seq[int8]): seq[Fpr] =
  result = newSeq[Fpr](x.len)
  for i in 0 ..< x.len: result[i] = fp.fromInt(int64(x[i]))

proc trySign(sm: var Sampler, f, g, bigF, bigG: seq[int8], hm: seq[uint32],
             logn: int, bound: uint64): seq[int16] =
  ## One signing attempt; empty when the sampled vector is too long.
  let n = 1 shl logn
  proc basis(): tuple[b00, b01, b10, b11: seq[Fpr]] =
    var b01 = smallToFpr(f)
    var b00 = smallToFpr(g)
    var b11 = smallToFpr(bigF)
    var b10 = smallToFpr(bigG)
    fft(b01, logn)
    fft(b00, logn)
    fft(b11, logn)
    fft(b10, logn)
    polyNeg(b01, logn)
    polyNeg(b11, logn)
    (b00, b01, b10, b11)

  var (b00, b01, b10, b11) = basis()
  var t0 = b01
  var t1, g00, g01, g11, nb01, c0, c1, tx, ty, a00, a01, a10, a11: seq[Fpr]
  defer:
    for v in [addr b00, addr b01, addr b10, addr b11, addr t0, addr t1, addr g00, addr g01, addr g11,
              addr nb01, addr c0, addr c1, addr tx, addr ty, addr a00, addr a01, addr a10, addr a11]:
      wipe(v[])
  polyMulSelfAdjFft(t0, logn)
  t1 = b00
  polyMulAdjFft(t1, b10, logn)
  polyMulSelfAdjFft(b00, logn)
  polyAdd(b00, t0, logn)
  g00 = b00
  t0 = b01
  polyMulAdjFft(b01, b11, logn)
  polyAdd(b01, t1, logn)
  g01 = b01
  polyMulSelfAdjFft(b10, logn)
  t1 = b11
  polyMulSelfAdjFft(t1, logn)
  polyAdd(b10, t1, logn)
  g11 = b10
  nb01 = t0

  c0 = newSeq[Fpr](n)
  for u in 0 ..< n: c0[u] = fp.fromInt(int64(hm[u]))
  fft(c0, logn)
  c1 = c0
  polyMulFft(c1, nb01, logn)
  polyMulConst(c1, fp.neg(fp.inverseOfQ), logn)
  polyMulFft(c0, b11, logn)
  polyMulConst(c0, fp.inverseOfQ, logn)
  sm.ffSampling(c0, c1, g00, g01, g11, logn, logn)

  (a00, a01, a10, a11) = basis()
  tx = c0
  ty = c1
  polyMulFft(tx, a00, logn)
  polyMulFft(ty, a10, logn)
  polyAdd(tx, ty, logn)
  ty = c0
  polyMulFft(ty, a01, logn)
  c0 = tx
  polyMulFft(c1, a11, logn)
  polyAdd(c1, ty, logn)
  ifft(c0, logn)
  ifft(c1, logn)

  var norm = 0'u64
  var s1 = newSeq[int16](n)
  for u in 0 ..< n:
    let z = int64(hm[u]) - fp.rint(c0[u])
    norm += uint64(z * z)
    s1[u] = int16(z)
  var s2 = newSeq[int16](n)
  for u in 0 ..< n:
    s2[u] = int16(-fp.rint(c1[u]))
    norm += uint64(int64(s2[u]) * int64(s2[u]))
  if norm <= bound: s2 else: @[]

func trimI8Encode(x: seq[int8], bits: int): seq[byte] =
  ## Signed fixed-width coefficients, big endian; empty when one is out of range.
  let maxv = (1 shl (bits - 1)) - 1
  for v in x:
    if int(v) < -maxv or int(v) > maxv: return
  let mask = (1'u32 shl bits) - 1
  var acc = 0'u32
  var accLen = 0
  for v in x:
    acc = (acc shl bits) or (uint32(cast[uint8](v)) and mask)
    accLen += bits
    while accLen >= 8:
      accLen -= 8
      result.add byte(acc shr accLen)
  if accLen > 0: result.add byte(acc shl (8 - accLen))

func modqEncode(h: seq[uint32]): seq[byte] =
  var acc = 0'u32
  var accLen = 0
  for v in h:
    acc = (acc shl 14) or v
    accLen += 14
    while accLen >= 8:
      accLen -= 8
      result.add byte(acc shr accLen)
  if accLen > 0: result.add byte(acc shl (8 - accLen))

proc keyGenDerand*(p: FalconParams, seed: openArray[byte]): tuple[publicKey, secretKey: seq[byte]] =
  ## Key pair from a 48-byte seed. Use `keyGen` unless you need reproducible
  ## keys. Raises `FalconError` for a seed of the wrong length.
  if seed.len != 48: raise newException(FalconError, "seed must be 48 bytes")
  var rng = initShake256()
  rng.absorb(seed)
  var key = generateKey(rng, p.logn)
  defer:
    wipe(key.f)
    wipe(key.g)
    wipe(key.bigF)
    wipe(key.bigG)
  result.secretKey.add byte(0x50 + p.logn)
  result.secretKey.add trimI8Encode(key.f, maxFgBits[p.logn])
  result.secretKey.add trimI8Encode(key.g, maxFgBits[p.logn])
  result.secretKey.add trimI8Encode(key.bigF, maxBigFgBits[p.logn])
  result.publicKey.add byte(p.logn)
  result.publicKey.add modqEncode(key.h)
  doAssert result.secretKey.len == p.secretKeyBytes and result.publicKey.len == p.publicKeyBytes

proc keyGen*(p: FalconParams): tuple[publicKey, secretKey: seq[byte]] =
  ## Key pair with randomness from the operating system.
  var seed = randomBytes(48)
  result = keyGenDerand(p, seed)
  wipe(seed)

proc signDerand*(p: FalconParams, secretKey, message, nonce, seed: openArray[byte]): seq[byte] =
  ## Signature from explicit randomness: a 40-byte `nonce` and a 48-byte `seed`.
  ## Use `sign` unless you need reproducible output. Raises `FalconError` for a
  ## malformed key or randomness of the wrong length.
  if secretKey.len != p.secretKeyBytes or secretKey[0] != byte(0x50 + p.logn):
    raise newException(FalconError, "invalid secret key")
  if nonce.len != nonceBytes or seed.len != 48:
    raise newException(FalconError, "nonce must be 40 bytes and seed 48 bytes")
  let n = p.degree
  var f = newSeq[int8](n)
  var g = newSeq[int8](n)
  var bigF = newSeq[int8](n)
  var pos = 1
  if not (trimI8Decode(f, maxFgBits[p.logn], secretKey, pos) and
          trimI8Decode(g, maxFgBits[p.logn], secretKey, pos) and
          trimI8Decode(bigF, maxBigFgBits[p.logn], secretKey, pos)) or pos != secretKey.len:
    raise newException(FalconError, "invalid secret key")
  var bigG = completePrivate(f, g, bigF, p.logn)
  defer:
    wipe(f)
    wipe(g)
    wipe(bigF)
    wipe(bigG)
  if bigG.len == 0: raise newException(FalconError, "invalid secret key")
  let hm = hashToPoint(p, nonce, message)
  var rng = initShake256()
  rng.absorb(seed)
  var sm = Sampler(sigmaMin: fp.sigmaMin[p.logn])
  defer: wipe(sm.prng)
  var s2: seq[int16]
  # A valid key succeeds within a few attempts; a key that does not satisfy
  # the NTRU equation never does, and must not hang the caller.
  var attempts = 0
  while s2.len == 0:
    if attempts == maxSigningAttempts:
      raise newException(FalconError, "no short signature found: invalid secret key")
    inc attempts
    sm.prng = initPrng(rng)
    s2 = trySign(sm, f, g, bigF, bigG, hm, p.logn, p.bound)
  let body = compEncode(s2)
  if body.len == 0 or 1 + nonceBytes + body.len > p.signatureMaxBytes:
    raise newException(FalconError, "signature does not fit")
  result.add byte(0x30 + p.logn)
  result.add nonce
  result.add body

proc sign*(p: FalconParams, secretKey, message: openArray[byte]): seq[byte] =
  ## Signature of `message` with fresh randomness from the operating system.
  var nonce = randomBytes(nonceBytes)
  var seed = randomBytes(48)
  result = signDerand(p, secretKey, message, nonce, seed)
  wipe(seed)
  wipe(nonce)
