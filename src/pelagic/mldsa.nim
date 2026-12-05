## ML-DSA (FIPS 204): lattice-based digital signatures, parameter sets 44, 65
## and 87. Written from the standard.
##
## Signing is hedged by default (fresh randomness mixed into the nonce).
## The rejection loop in signing and the rejection sampling of the secret
## vectors branch on values that the standard treats as public.

import ./[keccak, entropy, prehash, wipe, simd]
export PreHash

const
  Q = 8380417'i32
  D = 13
  QInv = 58728449'u32   # q^-1 mod 2^32
  Root = 1753'i64       # primitive 512th root of unity mod q

type
  Poly = array[256, int32]
  PolyVec = seq[Poly]

  MlDsaParams* = object
    name*: string
    k, l, eta, tau, beta, gamma1, gamma2, omega, cBytes: int

  MlDsaError* = object of CatchableError

const
  MlDsa44* = MlDsaParams(name: "ML-DSA-44", k: 4, l: 4, eta: 2, tau: 39, beta: 78,
                         gamma1: 1 shl 17, gamma2: (8380417 - 1) div 88, omega: 80, cBytes: 32)
  MlDsa65* = MlDsaParams(name: "ML-DSA-65", k: 6, l: 5, eta: 4, tau: 49, beta: 196,
                         gamma1: 1 shl 19, gamma2: (8380417 - 1) div 32, omega: 55, cBytes: 48)
  MlDsa87* = MlDsaParams(name: "ML-DSA-87", k: 8, l: 7, eta: 2, tau: 60, beta: 120,
                         gamma1: 1 shl 19, gamma2: (8380417 - 1) div 32, omega: 75, cBytes: 64)

func etaBits(p: MlDsaParams): int = (if p.eta == 2: 3 else: 4)
func gamma1Bits(p: MlDsaParams): int = (if p.gamma1 == 1 shl 17: 18 else: 20)
func w1Bits(p: MlDsaParams): int = (if p.gamma2 == (8380417 - 1) div 88: 6 else: 4)

func publicKeyBytes*(p: MlDsaParams): int = 32 + p.k * 320
func privateKeyBytes*(p: MlDsaParams): int = 128 + (p.k + p.l) * p.etaBits * 32 + p.k * 416
func signatureBytes*(p: MlDsaParams): int = p.cBytes + p.l * p.gamma1Bits * 32 + p.omega + p.k

func powMod(b, e: int64): int64 =
  var r = 1'i64
  var x = b mod int64(Q)
  var n = e
  while n > 0:
    if (n and 1) == 1: r = r * x mod int64(Q)
    x = x * x mod int64(Q)
    n = n shr 1
  r

func bitReverse8(x: int): int =
  for i in 0 ..< 8:
    if ((x shr i) and 1) == 1: result = result or (1 shl (7 - i))

const
  MontR = (1'i64 shl 32) mod int64(Q)

  # zeta^bitrev(k) in Montgomery form, centered in (-q/2, q/2).
  Zetas = block:
    var z: array[256, int32]
    for k in 0 ..< 256:
      var v = powMod(Root, int64(bitReverse8(k))) * MontR mod int64(Q)
      if v > int64(Q) div 2: v -= int64(Q)
      z[k] = int32(v)
    z

  # R^2 / 256 mod q: undoes the 1/R from the pointwise product and supplies
  # the 1/256 that the unscaled inverse NTT leaves out.
  InvNttScale = int64(MontR * MontR mod int64(Q) * powMod(256, int64(Q) - 2) mod int64(Q))

func montReduce(a: int64): int32 {.inline.} =
  ## a * 2^-32 mod q, for |a| < q * 2^31.
  let t = cast[int32](uint32(a and 0xffffffff'i64) * QInv)
  int32(ashr(a - int64(t) * int64(Q), 32))

func reduce32(a: int32): int32 {.inline.} =
  ## Representative in [-6283008, 6283008], congruent to a mod q.
  let t = ashr(int64(a) + (1 shl 22), 23)
  int32(int64(a) - t * int64(Q))

func caddq(a: int32): int32 {.inline.} =
  a + (ashr(a, 31) and Q)

func standard(a: int32): int32 {.inline.} =
  ## Representative in [0, q).
  caddq(reduce32(a))

when simdBuild:
  block:
    let zt = Zetas
    mldsaInitRaw(unsafeAddr zt[0], cint(InvNttScale))

func ntt(a: var Poly) =
  when simdBuild:
    if hasFeatures(FeatAvx2):
      mldsaNttRaw(addr a[0])
      return
  var k = 0
  var len = 128
  while len > 0:
    var start = 0
    while start < 256:
      inc k
      let zeta = int64(Zetas[k])
      for j in start ..< start + len:
        let t = montReduce(zeta * int64(a[j + len]))
        a[j + len] = a[j] - t
        a[j] = a[j] + t
      start += 2 * len
    len = len shr 1

func invNtt(a: var Poly) =
  ## Output carries a factor R = 2^32 that cancels the 1/R of `pointwise`.
  when simdBuild:
    if hasFeatures(FeatAvx2):
      mldsaInvNttRaw(addr a[0])
      return
  var k = 256
  var len = 1
  while len < 256:
    var start = 0
    while start < 256:
      dec k
      let zeta = -int64(Zetas[k])
      for j in start ..< start + len:
        let t = a[j]
        a[j] = t + a[j + len]
        a[j + len] = montReduce(zeta * int64(t - a[j + len]))
      start += 2 * len
    len = len shl 1
  for j in 0 ..< 256:
    a[j] = montReduce(InvNttScale * int64(a[j]))

func pointwiseAcc(acc: var Poly, a, b: Poly) =
  when simdBuild:
    if hasFeatures(FeatAvx2):
      mldsaPointwiseAccRaw(addr acc[0], unsafeAddr a[0], unsafeAddr b[0])
      return
  for i in 0 ..< 256:
    acc[i] += montReduce(int64(a[i]) * int64(b[i]))

func mulRow(row: PolyVec, v: PolyVec): Poly =
  for j in 0 ..< row.len:
    pointwiseAcc(result, row[j], v[j])
  for i in 0 ..< 256: result[i] = reduce32(result[i])

func nttVec(v: PolyVec): PolyVec =
  result = v
  for i in 0 ..< result.len: ntt(result[i])

func exceeds(a: Poly, bound: int): bool =
  ## True if any coefficient has centered absolute value >= bound. Branch-free
  ## in the coefficients.
  var bad = 0
  for i in 0 ..< 256:
    let c = reduce32(a[i])
    let m = ashr(c, 31)
    let abs = (c xor m) - m
    bad = bad or (((bound - 1 - int(abs)) shr 63) and 1)
  bad == 1

func power2Round(a: int32): (int32, int32) =
  let a1 = ashr(a + (1 shl (D - 1)) - 1, D)
  (a1, a - (a1 shl D))

func decompose(a: int32, gamma2: int): (int32, int32) =
  ## a in [0, q); returns (high, low) with a = high * 2*gamma2 + low.
  var a1 = ashr(a + 127, 7)
  if gamma2 == (8380417 - 1) div 32:
    a1 = ashr(a1 * 1025 + (1 shl 21), 22) and 15
  else:
    a1 = ashr(a1 * 11275 + (1 shl 23), 24)
    a1 = a1 xor (ashr(43 - a1, 31) and a1)
  var a0 = a - a1 * 2 * int32(gamma2)
  a0 -= ashr((Q - 1) div 2 - a0, 31) and Q
  (a1, a0)

func highBits(a: int32, gamma2: int): int32 = decompose(a, gamma2)[0]

func useHint(hint: bool, a: int32, gamma2: int): int32 =
  let (a1, a0) = decompose(a, gamma2)
  if not hint: return a1
  if gamma2 == (8380417 - 1) div 32:
    if a0 > 0: (a1 + 1) and 15 else: (a1 - 1) and 15
  else:
    if a0 > 0: (if a1 == 43: 0'i32 else: a1 + 1)
    else: (if a1 == 0: 43'i32 else: a1 - 1)

func packBits(dest: var seq[byte], values: openArray[int32], bits: int) =
  var acc = 0'u64
  var n = 0
  for v in values:
    acc = acc or (uint64(v) shl n)
    n += bits
    while n >= 8:
      dest.add byte(acc and 0xff)
      acc = acc shr 8
      n -= 8

func unpackBits(src: openArray[byte], bits: int): Poly =
  var acc = 0'u64
  var n = 0
  var pos = 0
  let mask = (1'u64 shl bits) - 1
  for i in 0 ..< 256:
    while n < bits:
      acc = acc or (uint64(src[pos]) shl n)
      inc pos
      n += 8
    result[i] = int32(acc and mask)
    acc = acc shr bits
    n -= bits

func packPoly(dest: var seq[byte], p: Poly, bits: int, base: int32 = 0, negate = false) =
  var v: array[256, int32]
  for i in 0 ..< 256:
    v[i] = if negate: base - p[i] else: p[i]
  packBits(dest, v, bits)

func unpackPoly(src: openArray[byte], bits: int, base: int32 = 0, negate = false): Poly =
  result = unpackBits(src, bits)
  if negate:
    for i in 0 ..< 256: result[i] = base - result[i]

func expandA(p: MlDsaParams, rho: openArray[byte]): seq[PolyVec] =
  ## FIPS 204, algorithm 32 (ExpandA); entries are already in the NTT domain.
  result = newSeq[PolyVec](p.k)
  for r in 0 ..< p.k: result[r] = newSeq[Poly](p.l)
  when simdBuild:
    if hasFeatures(FeatAvx2):
      let total = p.k * p.l
      var idx = 0
      while idx < total:
        var ij: array[8, byte]
        var tmp: array[4, Poly]
        for q in 0 ..< 4:
          let e = min(idx + q, total - 1)
          ij[2 * q] = byte(e mod p.l)
          ij[2 * q + 1] = byte(e div p.l)
        mldsaSampleA4Raw(addr tmp[0], unsafeAddr rho[0], addr ij[0])
        for q in 0 ..< min(4, total - idx):
          let e = idx + q
          result[e div p.l][e mod p.l] = tmp[q]
        idx += 4
      return
  for r in 0 ..< p.k:
    for s in 0 ..< p.l:
      var xof = initShake128()
      xof.absorb(rho)
      xof.absorb([byte s, byte r])
      var filled = 0
      var buf: array[168, byte]
      while filled < 256:
        xof.squeeze(buf)
        var i = 0
        while i < 168 and filled < 256:
          let z = int32(buf[i]) or (int32(buf[i + 1]) shl 8) or (int32(buf[i + 2] and 0x7f) shl 16)
          if z < Q:
            result[r][s][filled] = z
            inc filled
          i += 3

func boundedPoly(rho: openArray[byte], index, eta: int): Poly =
  ## FIPS 204, algorithm 31 (RejBoundedPoly).
  var xof = initShake256()
  xof.absorb(rho)
  xof.absorb([byte(index and 0xff), byte(index shr 8)])
  var filled = 0
  var buf: array[136, byte]
  while filled < 256:
    xof.squeeze(buf)
    for b in buf:
      for nib in [int32(b and 15), int32(b shr 4)]:
        if filled < 256:
          if eta == 2 and nib < 15:
            result[filled] = 2 - nib mod 5
            inc filled
          elif eta == 4 and nib < 9:
            result[filled] = 4 - nib
            inc filled

func expandMask(p: MlDsaParams, rho: openArray[byte], kappa: int): PolyVec =
  result = newSeq[Poly](p.l)
  let bits = p.gamma1Bits
  when simdBuild:
    if hasFeatures(FeatAvx2):
      var r = 0
      while r < p.l:
        var tails: array[8, byte]
        var buf: array[4 * 640, byte]
        for q in 0 ..< 4:
          let idx = kappa + min(r + q, p.l - 1)
          tails[2 * q] = byte(idx and 0xff)
          tails[2 * q + 1] = byte(idx shr 8)
        shake256x4Raw(addr buf[0], 640, unsafeAddr rho[0], csize_t(rho.len), addr tails[0], csize_t(32 * bits))
        for q in 0 ..< min(4, p.l - r):
          result[r + q] = unpackPoly(buf.toOpenArray(640 * q, 640 * q + 32 * bits - 1), bits, int32(p.gamma1), negate = true)
        wipe(buf)
        r += 4
      return
  for r in 0 ..< p.l:
    let idx = kappa + r
    let stream = shake256(@rho & @[byte(idx and 0xff), byte(idx shr 8)], 32 * bits)
    result[r] = unpackPoly(stream, bits, int32(p.gamma1), negate = true)

func sampleInBall(p: MlDsaParams, seed: openArray[byte]): Poly =
  ## FIPS 204, algorithm 29: tau coefficients of +-1, the rest zero.
  var xof = initShake256()
  xof.absorb(seed)
  var buf: array[136, byte]
  xof.squeeze(buf)
  var signs = 0'u64
  for i in 0 ..< 8: signs = signs or (uint64(buf[i]) shl (8 * i))
  var pos = 8
  for i in 256 - p.tau ..< 256:
    var j = 256
    while true:
      if pos == 136:
        xof.squeeze(buf)
        pos = 0
      j = int(buf[pos])
      inc pos
      if j <= i: break
    result[i] = result[j]
    result[j] = 1'i32 - 2'i32 * int32(signs and 1)
    signs = signs shr 1

func hash(parts: varargs[seq[byte]], outLen: int): seq[byte] =
  var xof = initShake256()
  for part in parts: xof.absorb(part)
  result = newSeq[byte](outLen)
  xof.squeeze(result)

func packHint(p: MlDsaParams, h: seq[Poly]): seq[byte] =
  result = newSeq[byte](p.omega + p.k)
  var index = 0
  for i in 0 ..< p.k:
    for j in 0 ..< 256:
      if h[i][j] != 0:
        result[index] = byte(j)
        inc index
    result[p.omega + i] = byte(index)

func unpackHint(p: MlDsaParams, y: openArray[byte], h: var seq[Poly]): bool =
  ## Strict decoding: indices strictly increasing within a polynomial, counts
  ## monotone and at most omega, and unused slots zero (FIPS 204, algorithm 21).
  h = newSeq[Poly](p.k)
  var index = 0
  for i in 0 ..< p.k:
    let limit = int(y[p.omega + i])
    if limit < index or limit > p.omega: return false
    let first = index
    while index < limit:
      if index > first and y[index - 1] >= y[index]: return false
      h[i][int(y[index])] = 1
      inc index
  for i in index ..< p.omega:
    if y[i] != 0: return false
  true

func encodeW1(p: MlDsaParams, w1: PolyVec): seq[byte] =
  for poly in w1: packPoly(result, poly, p.w1Bits)

func keyGenInternal(p: MlDsaParams, xi: openArray[byte]): tuple[pk, sk: seq[byte]] =
  doAssert xi.len == 32
  var expanded = shake256(@xi & @[byte p.k, byte p.l], 128)
  let rho = expanded[0 ..< 32]
  var rhoPrime = expanded[32 ..< 96]
  var kKey = expanded[96 ..< 128]
  let a = expandA(p, rho)
  var s1 = newSeq[Poly](p.l)
  var s2 = newSeq[Poly](p.k)
  var s1h: PolyVec
  var t0s = newSeq[Poly](p.k)
  defer:
    wipe(expanded)
    wipe(rhoPrime)
    wipe(kKey)
    wipe(s1)
    wipe(s2)
    wipe(s1h)
    wipe(t0s)
  for r in 0 ..< p.l: s1[r] = boundedPoly(rhoPrime, r, p.eta)
  for r in 0 ..< p.k: s2[r] = boundedPoly(rhoPrime, p.l + r, p.eta)
  s1h = nttVec(s1)
  var pk = rho
  for r in 0 ..< p.k:
    var t = mulRow(a[r], s1h)
    invNtt(t)
    var t1: Poly
    for i in 0 ..< 256:
      let (hi, lo) = power2Round(standard(t[i] + s2[r][i]))
      t1[i] = hi
      t0s[r][i] = lo
    packPoly(pk, t1, 10)
  var sk = rho & kKey & hash(pk, outLen = 64)
  for poly in s1: packPoly(sk, poly, p.etaBits, int32(p.eta), negate = true)
  for poly in s2: packPoly(sk, poly, p.etaBits, int32(p.eta), negate = true)
  for poly in t0s: packPoly(sk, poly, 13, 1 shl (D - 1), negate = true)
  (pk, sk)

func signMu*(p: MlDsaParams, sk, mu, rnd: openArray[byte]): seq[byte] =
  ## Signs a 64-byte message representative `mu` (FIPS 204, algorithm 7 after
  ## the hash of the message has been taken). `rnd` is 32 bytes, all zero for
  ## the deterministic variant.
  if mu.len != 64: raise newException(MlDsaError, "mu must be 64 bytes")
  if sk.len != p.privateKeyBytes:
    raise newException(MlDsaError, "private key has the wrong length")
  doAssert rnd.len == 32
  let rho = sk[0 ..< 32]
  var kKey = sk[32 ..< 64]
  let tr = sk[64 ..< 128]
  var pos = 128
  var s1 = newSeq[Poly](p.l)
  var s2 = newSeq[Poly](p.k)
  var t0 = newSeq[Poly](p.k)
  var s1h, s2h, t0h: PolyVec
  var rhoPP: seq[byte]
  defer:
    wipe(kKey)
    wipe(s1)
    wipe(s2)
    wipe(t0)
    wipe(s1h)
    wipe(s2h)
    wipe(t0h)
    wipe(rhoPP)
  let es = p.etaBits * 32
  for r in 0 ..< p.l:
    s1[r] = unpackPoly(sk.toOpenArray(pos, pos + es - 1), p.etaBits, int32(p.eta), true)
    pos += es
  for r in 0 ..< p.k:
    s2[r] = unpackPoly(sk.toOpenArray(pos, pos + es - 1), p.etaBits, int32(p.eta), true)
    pos += es
  for r in 0 ..< p.k:
    t0[r] = unpackPoly(sk.toOpenArray(pos, pos + 415), 13, 1 shl (D - 1), true)
    pos += 416
  s1h = nttVec(s1)
  s2h = nttVec(s2)
  t0h = nttVec(t0)
  let a = expandA(p, rho)
  rhoPP = hash(kKey, @rnd, @mu, outLen = 64)
  let gamma2 = p.gamma2
  var kappa = 0
  while kappa < 1000 * p.l:
    var y = expandMask(p, rhoPP, kappa)
    kappa += p.l
    var yh = nttVec(y)
    defer:
      wipe(y)
      wipe(yh)
    var w = newSeq[Poly](p.k)
    var w1 = newSeq[Poly](p.k)
    for r in 0 ..< p.k:
      w[r] = mulRow(a[r], yh)
      invNtt(w[r])
      for i in 0 ..< 256:
        w[r][i] = standard(w[r][i])
        w1[r][i] = highBits(w[r][i], gamma2)
    let cTilde = hash(@mu, encodeW1(p, w1), outLen = p.cBytes)
    var ch = sampleInBall(p, cTilde)
    ntt(ch)

    var z = newSeq[Poly](p.l)
    var rejected = false
    for r in 0 ..< p.l:
      var cs1: Poly
      pointwiseAcc(cs1, ch, s1h[r])
      invNtt(cs1)
      for i in 0 ..< 256: z[r][i] = reduce32(y[r][i] + cs1[i])
      if exceeds(z[r], p.gamma1 - p.beta): rejected = true
    if rejected: continue

    var h = newSeq[Poly](p.k)
    var hints = 0
    for r in 0 ..< p.k:
      var cs2, ct0: Poly
      pointwiseAcc(cs2, ch, s2h[r])
      invNtt(cs2)
      pointwiseAcc(ct0, ch, t0h[r])
      invNtt(ct0)
      var low: Poly
      for i in 0 ..< 256:
        let rA = standard(w[r][i] - cs2[i])
        let (hiA, loA) = decompose(rA, gamma2)
        low[i] = loA
        let hiB = highBits(standard(rA + ct0[i]), gamma2)
        h[r][i] = if hiA != hiB: 1 else: 0
        hints += int(h[r][i])
      if exceeds(low, gamma2 - p.beta) or exceeds(ct0, gamma2): rejected = true
    if rejected or hints > p.omega: continue

    result = cTilde
    for poly in z: packPoly(result, poly, p.gamma1Bits, int32(p.gamma1), negate = true)
    result.add packHint(p, h)
    return
  raise newException(MlDsaError, "signing did not terminate")

func messageRepresentative*(publicKey, mPrime: openArray[byte]): seq[byte] =
  ## mu = H(H(pk, 64) || M', 64), the value that signing and verification hash
  ## the message down to.
  hash(hash(@publicKey, outLen = 64), @mPrime, outLen = 64)

func signInternal*(p: MlDsaParams, sk, mPrime, rnd: openArray[byte]): seq[byte] =
  ## ML-DSA.Sign_internal for an already-formatted M' (FIPS 204, algorithm 7).
  ## Most callers want `sign` or `signDerand`.
  if sk.len != p.privateKeyBytes:
    raise newException(MlDsaError, "private key has the wrong length")
  signMu(p, sk, hash(@(sk.toOpenArray(64, 127)), @mPrime, outLen = 64), rnd)

func verifyMu*(p: MlDsaParams, pk, mu, sig: openArray[byte]): bool =
  ## Verifies a signature against a 64-byte message representative.
  if mu.len != 64 or pk.len != p.publicKeyBytes or sig.len != p.signatureBytes: return false
  let rho = pk[0 ..< 32]
  var t1 = newSeq[Poly](p.k)
  for r in 0 ..< p.k:
    t1[r] = unpackPoly(pk.toOpenArray(32 + 320 * r, 32 + 320 * r + 319), 10)
    for i in 0 ..< 256: t1[r][i] = t1[r][i] shl D
  let cTilde = sig[0 ..< p.cBytes]
  var pos = p.cBytes
  var z = newSeq[Poly](p.l)
  let zs = p.gamma1Bits * 32
  for r in 0 ..< p.l:
    z[r] = unpackPoly(sig.toOpenArray(pos, pos + zs - 1), p.gamma1Bits, int32(p.gamma1), true)
    pos += zs
    if exceeds(z[r], p.gamma1 - p.beta): return false
  var h: seq[Poly]
  if not unpackHint(p, sig.toOpenArray(pos, sig.high), h): return false

  let a = expandA(p, rho)
  var ch = sampleInBall(p, cTilde)
  ntt(ch)
  let zh = nttVec(z)
  var w1 = newSeq[Poly](p.k)
  for r in 0 ..< p.k:
    var w = mulRow(a[r], zh)
    var t = t1[r]
    ntt(t)
    var ct: Poly
    pointwiseAcc(ct, ch, t)
    for i in 0 ..< 256: w[i] = w[i] - reduce32(ct[i])
    invNtt(w)
    for i in 0 ..< 256:
      w1[r][i] = useHint(h[r][i] != 0, standard(w[i]), p.gamma2)
  let expected = hash(@mu, encodeW1(p, w1), outLen = p.cBytes)
  var diff = 0'u8
  for i in 0 ..< p.cBytes: diff = diff or (expected[i] xor cTilde[i])
  diff == 0

func verifyInternal*(p: MlDsaParams, pk, mPrime, sig: openArray[byte]): bool =
  ## ML-DSA.Verify_internal for an already-formatted M' (FIPS 204, algorithm 8).
  verifyMu(p, pk, messageRepresentative(pk, mPrime), sig)

func formatMessage(message, context: openArray[byte]): seq[byte] =
  if context.len > 255:
    raise newException(MlDsaError, "context is longer than 255 bytes")
  result = @[0'u8, byte context.len]
  result.add context
  result.add message

func keyGenDerand*(p: MlDsaParams, xi: openArray[byte]): tuple[publicKey, privateKey: seq[byte]] =
  ## Key pair from a 32-byte seed. Use `keyGen` unless you need reproducible keys.
  if xi.len != 32: raise newException(MlDsaError, "seed must be 32 bytes")
  let (pk, sk) = keyGenInternal(p, xi)
  (publicKey: pk, privateKey: sk)

proc keyGen*(p: MlDsaParams): tuple[publicKey, privateKey: seq[byte]] =
  var xi = randomBytes(32)
  result = keyGenDerand(p, xi)
  wipe(xi)

func signDerand*(p: MlDsaParams, privateKey, message: openArray[byte],
                 context: openArray[byte] = [], rnd: openArray[byte] = newSeq[byte](32)): seq[byte] =
  ## Signature with caller-supplied 32 bytes of randomness; all zero (the
  ## default) gives the deterministic variant of the standard.
  if rnd.len != 32: raise newException(MlDsaError, "rnd must be 32 bytes")
  signInternal(p, privateKey, formatMessage(message, context), rnd)

proc sign*(p: MlDsaParams, privateKey, message: openArray[byte],
           context: openArray[byte] = []): seq[byte] =
  ## Hedged signature (fresh randomness). Raises `MlDsaError` for a private key
  ## of the wrong length or a context longer than 255 bytes.
  var rnd = randomBytes(32)
  result = signDerand(p, privateKey, message, context, rnd)
  wipe(rnd)

func verify*(p: MlDsaParams, publicKey, message, signature: openArray[byte],
             context: openArray[byte] = []): bool =
  ## False for any invalid input, including wrong lengths and malformed hints.
  if context.len > 255: return false
  verifyInternal(p, publicKey, formatMessage(message, context), signature)

func preHashedChecked(message: openArray[byte], hash: PreHash, context: openArray[byte]): seq[byte] =
  if context.len > 255:
    raise newException(MlDsaError, "context is longer than 255 bytes")
  preHashed(message, hash, context)

func signPreHashDerand*(p: MlDsaParams, privateKey, message: openArray[byte], hash: PreHash,
                        context: openArray[byte] = [],
                        rnd: openArray[byte] = newSeq[byte](32)): seq[byte] =
  ## HashML-DSA signature: signs the digest of `message` instead of the message.
  if rnd.len != 32: raise newException(MlDsaError, "rnd must be 32 bytes")
  signInternal(p, privateKey, preHashedChecked(message, hash, context), rnd)

proc signPreHash*(p: MlDsaParams, privateKey, message: openArray[byte], hash: PreHash,
                  context: openArray[byte] = []): seq[byte] =
  signPreHashDerand(p, privateKey, message, hash, context, randomBytes(32))

func verifyPreHash*(p: MlDsaParams, publicKey, message, signature: openArray[byte],
                    hash: PreHash, context: openArray[byte] = []): bool =
  if context.len > 255: return false
  verifyInternal(p, publicKey, preHashed(message, hash, context), signature)
