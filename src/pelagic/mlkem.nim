## ML-KEM (FIPS 203): ML-KEM-512, ML-KEM-768 and ML-KEM-1024.
##
## Written in Nim from the FIPS 203 specification.
##
## Secret-dependent control flow is avoided: reductions, compression and the
## final ciphertext check use arithmetic and masks, not branches or table
## lookups indexed by secrets.
##
## Status: experimental, not audited.

import ./[keccak, entropy, wipe, simd]

const
  N = 256
  Q = 3329

type
  MlKemParams* = object
    k*, eta1*, eta2*, du*, dv*: int

  Poly = array[N, int16]

  MlKemError* = object of CatchableError

const
  MlKem512* = MlKemParams(k: 2, eta1: 3, eta2: 2, du: 10, dv: 4)
  MlKem768* = MlKemParams(k: 3, eta1: 2, eta2: 2, du: 10, dv: 4)
  MlKem1024* = MlKemParams(k: 4, eta1: 2, eta2: 2, du: 11, dv: 5)

func ekBytes*(p: MlKemParams): int = 384 * p.k + 32
func dkBytes*(p: MlKemParams): int = 768 * p.k + 96
func ctBytes*(p: MlKemParams): int = 32 * (p.du * p.k + p.dv)

const Zetas: array[128, int16] = [
  -1044'i16, -758, -359, -1517, 1493, 1422, 287, 202, -171, 622, 1577,
  182, 962, -1202, -1474, 1468, 573, -1325, 264, 383, -829, 1458,
  -1602, -130, -681, 1017, 732, 608, -1542, 411, -205, -1571, 1223,
  652, -552, 1015, -1293, 1491, -282, -1544, 516, -8, -320, -666,
  -1618, -1162, 126, 1469, -853, -90, -271, 830, 107, -1421, -247,
  -951, -398, 961, -1508, -725, 448, -1065, 677, -1275, -1103, 430,
  555, 843, -1251, 871, 1550, 105, 422, 587, 177, -235, -291,
  -460, 1574, 1653, -246, 778, 1159, -147, -777, 1483, -602, 1119,
  -1590, 644, -872, 349, 418, 329, -156, -75, 817, 1097, 603,
  610, 1322, -1285, -1465, 384, -1215, -136, 1218, -1335, -874, 220,
  -1187, -1659, -1185, -1530, -1278, 794, -1510, -854, -870, 478, -108,
  -308, 996, 991, 958, -1460, 1522, 1628]

func montgomeryReduce(a: int32): int32 {.inline.} =
  ## a * 2^-16 mod q, result in (-q, q) for |a| < q * 2^15.
  # Multiply in uint32: with uint16 operands C promotes to signed int, and
  # 65535 * 62209 would overflow it (undefined behaviour).
  let low = cast[uint32](a) and 0xffff'u32
  let t = int32(cast[int16](uint16((low * 62209'u32) and 0xffff'u32)))
  ashr(a - t * Q, 16)

func fqmul(a, b: int32): int32 {.inline.} =
  montgomeryReduce(a * b)

func barrettReduce(a: int32): int32 {.inline.} =
  ## Centered representative of a mod q, in [-(q-1)/2, (q-1)/2].
  let t = ashr(20159'i32 * a + (1'i32 shl 25), 26)
  a - t * Q

func toUnsigned(a: int32): int32 {.inline.} =
  ## Map a value in (-q, q) to [0, q) without branching.
  a + (ashr(a, 31) and Q)

func reduceCanonical(a: int32): int32 {.inline.} =
  toUnsigned(barrettReduce(a))

when simdBuild:
  block:
    let zt = Zetas
    mlkemInitRaw(unsafeAddr zt[0])

func ntt(r: var Poly) =
  when simdBuild:
    if hasFeatures(FeatAvx2):
      mlkemNttRaw(addr r[0])
      return
  var k = 1
  var len = 128
  while len >= 2:
    var start = 0
    while start < N:
      let zeta = int32(Zetas[k])
      inc k
      for j in start ..< start + len:
        let t = fqmul(zeta, int32(r[j + len]))
        r[j + len] = int16(int32(r[j]) - t)
        r[j] = int16(int32(r[j]) + t)
      start += 2 * len
    len = len shr 1

func invNttToMont(r: var Poly) =
  when simdBuild:
    if hasFeatures(FeatAvx2):
      mlkemInvNttRaw(addr r[0])
      return
  var k = 127
  var len = 2
  while len <= 128:
    var start = 0
    while start < N:
      let zeta = int32(Zetas[k])
      dec k
      for j in start ..< start + len:
        let t = int32(r[j])
        r[j] = int16(barrettReduce(t + int32(r[j + len])))
        r[j + len] = int16(fqmul(zeta, int32(r[j + len]) - t))
      start += 2 * len
    len = len shl 1
  for j in 0 ..< N:
    r[j] = int16(fqmul(int32(r[j]), 1441))

func polyReduce(r: var Poly) =
  for i in 0 ..< N:
    r[i] = int16(barrettReduce(int32(r[i])))

func polyToMont(r: var Poly) =
  for i in 0 ..< N:
    r[i] = int16(fqmul(int32(r[i]), 1353))

func polyAdd(r: var Poly, a: Poly) =
  for i in 0 ..< N:
    r[i] = int16(int32(r[i]) + int32(a[i]))

func polySub(r: var Poly, a: Poly) =
  for i in 0 ..< N:
    r[i] = int16(int32(r[i]) - int32(a[i]))

func baseMul(r: var Poly, off: int, a, b: Poly, zeta: int32) =
  r[off] = int16(fqmul(fqmul(int32(a[off + 1]), int32(b[off + 1])), zeta) +
                 fqmul(int32(a[off]), int32(b[off])))
  r[off + 1] = int16(fqmul(int32(a[off]), int32(b[off + 1])) +
                     fqmul(int32(a[off + 1]), int32(b[off])))

func polyBaseMulAcc(r: var Poly, a, b: Poly) =
  ## r += a * b in the NTT domain (result carries a factor 2^-16).
  when simdBuild:
    if hasFeatures(FeatAvx2):
      mlkemBaseMulAccRaw(addr r[0], unsafeAddr a[0], unsafeAddr b[0])
      return
  var t: Poly
  for i in 0 ..< N div 4:
    let zeta = int32(Zetas[64 + i])
    baseMul(t, 4 * i, a, b, zeta)
    baseMul(t, 4 * i + 2, a, b, -zeta)
  polyAdd(r, t)

func compressCoeff(x: int32, d: int): int32 {.inline.} =
  ## round(2^d * x / q) mod 2^d, for x in [0, q). Division by q is replaced
  ## by a multiplication that is exact for every x and every d used here.
  let n = (uint64(x) shl d) + 1664'u64
  int32((n * 1290168'u64) shr 32) and ((1'i32 shl d) - 1)

func decompressCoeff(y: int32, d: int): int32 {.inline.} =
  ashr(y * Q + (1'i32 shl (d - 1)), d)

func byteEncode(p: Poly, d: int, output: var openArray[byte], offset: int) =
  ## Pack 256 coefficients of d bits each, little endian bit order.
  var acc = 0'u32
  var bits = 0
  var pos = offset
  for i in 0 ..< N:
    acc = acc or (uint32(p[i]) shl bits)
    bits += d
    while bits >= 8:
      output[pos] = byte(acc and 0xff)
      inc pos
      acc = acc shr 8
      bits -= 8

func byteDecode(input: openArray[byte], offset: int, d: int): Poly =
  var acc = 0'u32
  var bits = 0
  var pos = offset
  let mask = (1'u32 shl d) - 1
  for i in 0 ..< N:
    while bits < d:
      acc = acc or (uint32(input[pos]) shl bits)
      inc pos
      bits += 8
    result[i] = int16(acc and mask)
    acc = acc shr d
    bits -= d

func polyCompressEncode(p: Poly, d: int, output: var openArray[byte], offset: int) =
  var c: Poly
  for i in 0 ..< N:
    c[i] = int16(compressCoeff(reduceCanonical(int32(p[i])), d))
  byteEncode(c, d, output, offset)

func polyDecodeDecompress(input: openArray[byte], offset: int, d: int): Poly =
  result = byteDecode(input, offset, d)
  for i in 0 ..< N:
    result[i] = int16(decompressCoeff(int32(result[i]), d))

func sampleNtt(rho: openArray[byte], i, j: int): Poly =
  ## SampleNTT: rejection sampling from SHAKE128(rho || j || i). The rho and
  ## the indices are public, so the data-dependent loop is not a secret leak.
  ## The stream is read a block at a time; bytes squeezed past the last
  ## accepted coefficient are not used for anything.
  var xof = initShake128()
  xof.absorb(rho)
  xof.absorb([byte(j), byte(i)])
  var buf: array[168, byte]
  var n = 0
  while n < N:
    xof.squeeze(buf)
    var pos = 0
    while pos < 168 and n < N:
      let d1 = int32(buf[pos]) + 256'i32 * int32(buf[pos + 1] and 0x0f)
      let d2 = int32(buf[pos + 1] shr 4) + 16'i32 * int32(buf[pos + 2])
      pos += 3
      if d1 < Q:
        result[n] = int16(d1)
        inc n
      if d2 < Q and n < N:
        result[n] = int16(d2)
        inc n

func cbdFromBytes(b: openArray[byte], eta: int): Poly =
  ## The centered binomial distribution, several coefficients per loaded word.
  if eta == 2:
    for i in 0 ..< N div 8:
      var t = 0'u32
      for k in 0 ..< 4: t = t or (uint32(b[4 * i + k]) shl (8 * k))
      let d = (t and 0x55555555'u32) + ((t shr 1) and 0x55555555'u32)
      for k in 0 ..< 8:
        result[8 * i + k] = int16(int32((d shr (4 * k)) and 3) - int32((d shr (4 * k + 2)) and 3))
  else:
    for i in 0 ..< N div 4:
      var t = 0'u32
      for k in 0 ..< 3: t = t or (uint32(b[3 * i + k]) shl (8 * k))
      let d = (t and 0x249249'u32) + ((t shr 1) and 0x249249'u32) + ((t shr 2) and 0x249249'u32)
      for k in 0 ..< 4:
        result[4 * i + k] = int16(int32((d shr (6 * k)) and 7) - int32((d shr (6 * k + 3)) and 7))

func samplePolyCbd(seed: openArray[byte], nonce: byte, eta: int): Poly =
  ## PRF_eta(seed, nonce) = SHAKE256(seed || nonce, 64 * eta), then the
  ## centered binomial distribution.
  var xof = initShake256()
  xof.absorb(seed)
  xof.absorb([nonce])
  var b: array[192, byte]
  xof.squeeze(b.toOpenArray(0, 64 * eta - 1))
  result = cbdFromBytes(b, eta)
  wipe(b)

func noise(seed: openArray[byte], nonce0, count, eta: int): array[8, Poly] =
  ## samplePolyCbd for nonces nonce0 ..< nonce0 + count, four at a time when
  ## the vector code is available. The seed is secret and is wiped here.
  when simdBuild:
    if hasFeatures(FeatAvx2):
      var i = 0
      while i < count:
        var nonces: array[4, byte]
        for l in 0 ..< 4: nonces[l] = byte(nonce0 + min(i + l, count - 1))
        var buf: array[4 * 272, byte]
        mlkemPrf4Raw(addr buf[0], unsafeAddr seed[0], addr nonces[0], csize_t(64 * eta))
        for l in 0 ..< min(4, count - i):
          result[i + l] = cbdFromBytes(buf.toOpenArray(272 * l, 272 * l + 64 * eta - 1), eta)
        wipe(buf)
        i += 4
      return
  for i in 0 ..< count:
    result[i] = samplePolyCbd(seed, byte(nonce0 + i), eta)

type PolyVec = array[4, Poly]

func hashG(data: openArray[byte]): array[64, byte] = sha3_512(data)
func hashH(data: openArray[byte]): array[32, byte] = sha3_256(data)

func concat(parts: varargs[seq[byte]]): seq[byte] =
  for p in parts: result.add p

func matrixEntry(rho: openArray[byte], i, j: int, transposed: bool): Poly =
  ## A_hat[i][j] = SampleNTT(rho || j || i); the transpose swaps i and j.
  if transposed: sampleNtt(rho, j, i) else: sampleNtt(rho, i, j)

func genMatrix(p: MlKemParams, rho: openArray[byte], transposed: bool): array[16, Poly] =
  ## A_hat (or its transpose) as result[i * k + j].
  when simdBuild:
    if hasFeatures(FeatAvx2):
      let total = p.k * p.k
      var idx = 0
      while idx < total:
        var ij: array[8, byte]
        var tmp: array[4, Poly]
        for l in 0 ..< 4:
          let e = min(idx + l, total - 1)
          let i = e div p.k
          let j = e mod p.k
          ij[2 * l] = byte(if transposed: i else: j)
          ij[2 * l + 1] = byte(if transposed: j else: i)
        mlkemSampleNtt4Raw(addr tmp[0], unsafeAddr rho[0], addr ij[0])
        for l in 0 ..< min(4, total - idx): result[idx + l] = tmp[l]
        idx += 4
      return
  for i in 0 ..< p.k:
    for j in 0 ..< p.k:
      result[i * p.k + j] = matrixEntry(rho, i, j, transposed)

func kpkeKeyGen(p: MlKemParams, d: openArray[byte]): tuple[ek, dkPke: seq[byte]] =
  var seedInput = concat(@d, @[byte(p.k)])
  var g = hashG(seedInput)
  let rho = g[0 ..< 32]
  var sigma = g[32 ..< 64]
  var s, e, t: PolyVec
  var nz = noise(sigma, 0, 2 * p.k, p.eta1)
  for i in 0 ..< p.k:
    s[i] = nz[i]
    e[i] = nz[p.k + i]
  wipe(nz)
  for i in 0 ..< p.k:
    ntt(s[i])
    polyReduce(s[i])
    ntt(e[i])
  let am = genMatrix(p, rho, false)
  for i in 0 ..< p.k:
    for j in 0 ..< p.k:
      polyBaseMulAcc(t[i], am[i * p.k + j], s[j])
    polyToMont(t[i])
    polyAdd(t[i], e[i])
    polyReduce(t[i])
  result.ek = newSeq[byte](ekBytes(p))
  result.dkPke = newSeq[byte](384 * p.k)
  for i in 0 ..< p.k:
    var tc, sc: Poly
    for c in 0 ..< N:
      tc[c] = int16(reduceCanonical(int32(t[i][c])))
      sc[c] = int16(reduceCanonical(int32(s[i][c])))
    byteEncode(tc, 12, result.ek, 384 * i)
    byteEncode(sc, 12, result.dkPke, 384 * i)
    wipe(sc)
  for i in 0 ..< 32:
    result.ek[384 * p.k + i] = rho[i]
  wipe(seedInput)
  wipe(g)
  wipe(sigma)
  wipe(s)
  wipe(e)

func kpkeEncrypt(p: MlKemParams, ek, m, r: openArray[byte]): seq[byte] =
  var tHat, y, u: PolyVec
  for i in 0 ..< p.k:
    tHat[i] = byteDecode(ek, 384 * i, 12)
  let rho = ek[384 * p.k ..< 384 * p.k + 32]
  var e1: PolyVec
  var ny = noise(r, 0, p.k, p.eta1)
  for i in 0 ..< p.k: y[i] = ny[i]
  var ne = noise(r, p.k, p.k + 1, p.eta2)
  for i in 0 ..< p.k: e1[i] = ne[i]
  var e2 = ne[p.k]
  wipe(ny)
  wipe(ne)
  for i in 0 ..< p.k:
    ntt(y[i])
  let at = genMatrix(p, rho, true)
  for i in 0 ..< p.k:
    for j in 0 ..< p.k:
      polyBaseMulAcc(u[i], at[i * p.k + j], y[j])
    invNttToMont(u[i])
    polyAdd(u[i], e1[i])
    polyReduce(u[i])
  var v: Poly
  for i in 0 ..< p.k:
    polyBaseMulAcc(v, tHat[i], y[i])
  invNttToMont(v)
  polyAdd(v, e2)
  var mu: Poly
  for i in 0 ..< N:
    let bit = int32((m[i shr 3] shr (i and 7)) and 1)
    mu[i] = int16(decompressCoeff(bit, 1))
  polyAdd(v, mu)
  polyReduce(v)
  result = newSeq[byte](ctBytes(p))
  for i in 0 ..< p.k:
    polyCompressEncode(u[i], p.du, result, 32 * p.du * i)
  polyCompressEncode(v, p.dv, result, 32 * p.du * p.k)
  wipe(y)
  wipe(e1)
  wipe(e2)
  wipe(mu)

func kpkeDecrypt(p: MlKemParams, dkPke, c: openArray[byte]): array[32, byte] =
  var u, sHat: PolyVec
  for i in 0 ..< p.k:
    u[i] = polyDecodeDecompress(c, 32 * p.du * i, p.du)
    ntt(u[i])
    sHat[i] = byteDecode(dkPke, 384 * i, 12)
  var v = polyDecodeDecompress(c, 32 * p.du * p.k, p.dv)
  var w: Poly
  for i in 0 ..< p.k:
    polyBaseMulAcc(w, sHat[i], u[i])
  invNttToMont(w)
  polySub(v, w)
  polyReduce(v)
  for i in 0 ..< N:
    let bit = compressCoeff(reduceCanonical(int32(v[i])), 1)
    result[i shr 3] = result[i shr 3] or (byte(bit) shl (i and 7))
  wipe(sHat)
  wipe(w)
  wipe(v)

func ctEqual(a, b: openArray[byte]): uint8 =
  ## 1 if equal, 0 otherwise, without early exit on the contents. Lengths are
  ## public; arrays of different length are simply "not equal". This
  ## function cannot raise.
  if a.len != b.len:
    return 0
  var diff = 0'u32
  for i in 0 ..< a.len:
    diff = diff or uint32(a[i] xor b[i])
  uint8((diff - 1'u32) shr 31)

func ctSelect(flag: uint8, a, b: array[32, byte]): array[32, byte] =
  ## a if flag == 1 else b.
  let mask = byte(0'u8 - flag)
  for i in 0 ..< 32:
    result[i] = (a[i] and mask) or (b[i] and not mask)

func checkLen(what: string, got, want: int) =
  if got != want:
    raise newException(MlKemError, what & " has length " & $got & ", expected " & $want)

func isValidEncapsulationKey*(p: MlKemParams, ek: openArray[byte]): bool =
  ## FIPS 203 section 7.2 input check: right length, and every 12-bit
  ## coefficient is below q (decoding then re-encoding gives the same bytes).
  ## `encaps` performs this check itself; it is exposed so that keys can be
  ## validated when they are received.
  if ek.len != ekBytes(p):
    return false
  var again = newSeq[byte](384 * p.k)
  for i in 0 ..< p.k:
    var t = byteDecode(ek, 384 * i, 12)
    for c in 0 ..< N:
      t[c] = int16(int32(t[c]) mod Q)
    byteEncode(t, 12, again, 384 * i)
  ctEqual(again, ek.toOpenArray(0, 384 * p.k - 1)) == 1

func isValidDecapsulationKey*(p: MlKemParams, dk: openArray[byte]): bool =
  ## FIPS 203 section 7.3 input check: right length, and the stored hash of
  ## the encapsulation key matches the encapsulation key inside `dk`.
  if dk.len != dkBytes(p):
    return false
  let ek = dk[384 * p.k ..< 768 * p.k + 32]
  let h = dk[768 * p.k + 32 ..< 768 * p.k + 64]
  ctEqual(hashH(ek), h) == 1

func checkEncapsulationKey(p: MlKemParams, ek: openArray[byte]) =
  checkLen("encapsulation key", ek.len, ekBytes(p))
  if not isValidEncapsulationKey(p, ek):
    raise newException(MlKemError, "encapsulation key is not a valid encoding")

func keyGenDerand*(p: MlKemParams, d, z: openArray[byte]): tuple[ek, dk: seq[byte]] =
  ## Deterministic key generation (ML-KEM.KeyGen_internal). `d` and `z` are
  ## 32-byte seeds. Use `keyGen` unless you need reproducible keys.
  checkLen("seed d", d.len, 32)
  checkLen("seed z", z.len, 32)
  let (ek, dkPke) = kpkeKeyGen(p, d)
  var dkPkeSecret = dkPke
  let h = hashH(ek)
  result.ek = ek
  result.dk = concat(dkPkeSecret, ek, @h, @z)
  wipe(dkPkeSecret)

func encapsDerand*(p: MlKemParams, ek, m: openArray[byte]):
    tuple[ct: seq[byte], sharedSecret: array[32, byte]] =
  ## Deterministic encapsulation (ML-KEM.Encaps_internal) with a 32-byte
  ## message `m`. Use `encaps` unless you need reproducible output.
  checkLen("message m", m.len, 32)
  checkEncapsulationKey(p, ek)
  var g = hashG(concat(@m, @(hashH(ek))))
  for i in 0 ..< 32:
    result.sharedSecret[i] = g[i]
  var r = g[32 ..< 64]
  result.ct = kpkeEncrypt(p, ek, m, r)
  wipe(r)
  wipe(g)

func decaps*(p: MlKemParams, dk, ct: openArray[byte]): array[32, byte] =
  ## ML-KEM.Decaps with implicit rejection: a malformed or tampered
  ## ciphertext returns a pseudo-random secret, never an error.
  checkLen("decapsulation key", dk.len, dkBytes(p))
  checkLen("ciphertext", ct.len, ctBytes(p))
  var dkPke = dk[0 ..< 384 * p.k]
  let ek = dk[384 * p.k ..< 768 * p.k + 32]
  let h = dk[768 * p.k + 32 ..< 768 * p.k + 64]
  let z = dk[768 * p.k + 64 ..< 768 * p.k + 96]
  if not isValidDecapsulationKey(p, dk):
    raise newException(MlKemError, "decapsulation key failed its hash check")
  var m2 = kpkeDecrypt(p, dkPke, ct)
  var g = hashG(concat(@m2, @h))
  var kPrime: array[32, byte]
  for i in 0 ..< 32:
    kPrime[i] = g[i]
  var kBar = shake256(concat(@z, @ct), 32)
  var kRej: array[32, byte]
  for i in 0 ..< 32:
    kRej[i] = kBar[i]
  var r = g[32 ..< 64]
  let ct2 = kpkeEncrypt(p, ek, m2, r)
  result = ctSelect(ctEqual(ct, ct2), kPrime, kRej)
  wipe(dkPke)
  wipe(m2)
  wipe(g)
  wipe(r)
  wipe(kPrime)
  wipe(kBar)
  wipe(kRej)

proc keyGen*(p: MlKemParams): tuple[ek, dk: seq[byte]] =
  ## Generate a key pair with randomness from the operating system.
  var d = randomBytes(32)
  var z = randomBytes(32)
  result = keyGenDerand(p, d, z)
  wipe(d)
  wipe(z)

proc encaps*(p: MlKemParams, ek: openArray[byte]):
    tuple[ct: seq[byte], sharedSecret: array[32, byte]] =
  ## Encapsulate a fresh shared secret to `ek`.
  var m = randomBytes(32)
  result = encapsDerand(p, ek, m)
  wipe(m)
