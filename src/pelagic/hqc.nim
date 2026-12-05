## HQC-1, HQC-3 and HQC-5 (Hamming Quasi-Cyclic), a code-based key
## encapsulation mechanism chosen by NIST in 2025 as a second standard next to
## ML-KEM. Its security rests on decoding random quasi-cyclic codes, not on
## lattices.
##
## This is HQC as in release v5.1.0 of the HQC submission. The FIPS standard
## for HQC (FIPS 207) was still a draft when this was written, so a later
## release can change the algorithm and with it this module's output. The
## scheme uses a concatenated Reed-Muller and Reed-Solomon code and the
## Fujisaki-Okamoto transform with implicit rejection. The private key is the 32-byte seed from which everything is
## rederived.
##
## Secret-dependent work uses masks, never branches or indexes. The generator
## polynomial and the decoder's evaluation tables are computed at compile time.

import ./[keccak, entropy, wipe]

type
  HqcParams* = object
    name*: string
    n, n1, n2, omega, omegaR, k, t: int
    mu: uint64
    threshold: uint32
    generator: seq[uint32]         # Reed-Solomon generator polynomial, monic
    synd: seq[seq[uint32]]         # alpha^((i+1) * j), i < 2t, j < n1 - 1
    evalPow: seq[seq[uint32]]      # beta^j for each message position, j < t

  HqcError* = object of CatchableError

const
  SeedBytes = 32
  SaltBytes = 16
  GfPoly = 0x11B'u32

func gfMulC(a, b: uint32): uint32 =
  ## Multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1, with masks.
  var x = a
  var y = b
  for _ in 0 ..< 8:
    result = result xor (x and (0'u32 - (y and 1)))
    x = (x shl 1) xor (GfPoly and (0'u32 - ((x shr 7) and 1)))
    y = y shr 1

func gfSquare(a: uint32): uint32 = gfMulC(a, a)

func gfInverse(a: uint32): uint32 =
  ## a^254 by the addition chain 1 2 3 4 7 11 15 30 60 120 127 254.
  var inv = gfSquare(a)
  let a3 = gfMulC(inv, a)
  inv = gfSquare(inv)
  let a7 = gfMulC(inv, a3)
  let a11 = gfMulC(inv, a7)
  inv = gfMulC(a11, inv)
  inv = gfSquare(inv)
  inv = gfSquare(inv)
  inv = gfSquare(inv)
  inv = gfMulC(inv, a7)
  gfSquare(inv)

func makeParams(name: string, n, n1, n2, omega, omegaR, k, t: int, mu: uint64,
                threshold: uint32): HqcParams =
  result = HqcParams(name: name, n: n, n1: n1, n2: n2, omega: omega, omegaR: omegaR,
                     k: k, t: t, mu: mu, threshold: threshold)
  var pw: array[255, uint32]
  pw[0] = 1
  for i in 1 ..< 255: pw[i] = gfMulC(pw[i - 1], 3)
  var g = newSeq[uint32](2 * t + 1)
  g[0] = 1
  var deg = 0
  for i in 1 .. 2 * t:
    let a = pw[i mod 255]
    for j in countdown(deg + 1, 1):
      g[j] = g[j - 1] xor gfMulC(a, g[j])
    g[0] = gfMulC(a, g[0])
    inc deg
  result.generator = g
  result.synd = newSeq[seq[uint32]](2 * t)
  for i in 0 ..< 2 * t:
    result.synd[i] = newSeq[uint32](n1 - 1)
    for j in 1 ..< n1: result.synd[i][j - 1] = pw[((i + 1) * j) mod 255]
  result.evalPow = newSeq[seq[uint32]](k)
  for i in 0 ..< k:
    let pos = n1 - k + i
    let e = (255 - pos mod 255) mod 255
    result.evalPow[i] = newSeq[uint32](t)
    for j in 0 ..< t: result.evalPow[i][j] = pw[(e * (j + 1)) mod 255]

const
  Hqc1* = makeParams("HQC-1", 17669, 46, 384, 67, 76, 16, 15, 243079'u64, 16767881'u32)
  Hqc3* = makeParams("HQC-3", 35851, 56, 640, 101, 114, 24, 16, 119800'u64, 16742417'u32)
  Hqc5* = makeParams("HQC-5", 57637, 90, 640, 132, 150, 32, 29, 74517'u64, 16772367'u32)

func vecNBytes(p: HqcParams): int = (p.n + 7) div 8
func vecNWords(p: HqcParams): int = (p.n + 63) div 64
func n1n2(p: HqcParams): int = p.n1 * p.n2
func vecN1N2Bytes(p: HqcParams): int = p.n1n2 div 8
func vecN1N2Words(p: HqcParams): int = p.n1n2 div 64

func publicKeyBytes*(p: HqcParams): int = SeedBytes + p.vecNBytes
func privateKeyBytes*(p: HqcParams): int = SeedBytes
func ciphertextBytes*(p: HqcParams): int = p.vecNBytes + p.vecN1N2Bytes + SaltBytes
func sharedSecretBytes*(p: HqcParams): int = 32
func messageBytes(p: HqcParams): int = p.k

func nonzeroMask(x: uint32): uint32 {.inline.} =
  ## All ones if x is not zero, else 0, for any x.
  0'u32 - ((x or (0'u32 - x)) shr 31)

func isZero8(x: uint32): uint32 {.inline.} =
  ## 1 if x is zero, else 0, for x below 256.
  (((x or (0'u32 - x)) shr 8) and 1) xor 1

func u16(x: uint32): uint32 {.inline.} = x and 0xffff'u32

func rsEncode(p: HqcParams, msg: openArray[byte]): seq[byte] =
  let r = p.n1 - p.k
  var cdw = newSeq[uint32](r)
  for i in 0 ..< p.k:
    let gate = uint32(msg[p.k - 1 - i]) xor cdw[r - 1]
    for kk in countdown(r - 1, 1):
      cdw[kk] = cdw[kk - 1] xor gfMulC(gate, p.generator[kk])
    cdw[0] = gfMulC(gate, p.generator[0])
  result = newSeq[byte](p.n1)
  for i in 0 ..< r: result[i] = byte(cdw[i])
  for i in 0 ..< p.k: result[r + i] = msg[i]

func evalPoly(poly: openArray[uint32], pows: openArray[uint32], t: int): uint32 =
  result = poly[0]
  for j in 1 .. t: result = result xor gfMulC(poly[j], pows[j - 1])

func rsCorrect(p: HqcParams, cdw: openArray[byte], syndromes, sigma: seq[uint32]): seq[byte]

func rsDecode(p: HqcParams, cdw: openArray[byte]): seq[byte] =
  let t = p.t
  var syndromes = newSeq[uint32](2 * t)
  for i in 0 ..< 2 * t:
    for j in 1 ..< p.n1:
      syndromes[i] = syndromes[i] xor gfMulC(uint32(cdw[j]), p.synd[i][j - 1])
    syndromes[i] = syndromes[i] xor uint32(cdw[0])

  # error locator polynomial, a constant-time form of Berlekamp-Massey
  var sigma = newSeq[uint32](t + 1)
  sigma[0] = 1
  var degSigma = 0'u32
  var xSigmaRho = newSeq[uint32](t + 1)
  xSigmaRho[1] = 1
  var degSigmaRho = 0'u32
  var rho = 0xffff'u32
  var dRho = 1'u32
  var dMu = syndromes[0]
  for mu in 0 ..< 2 * t:
    let dNonzero = nonzeroMask(dMu)
    let sigmaMu = sigma
    let degSigmaMu = degSigma
    let dOverRho = gfMulC(dMu, gfInverse(dRho))
    for i in 1 .. min(mu + 1, t):
      sigma[i] = sigma[i] xor gfMulC(dOverRho, xSigmaRho[i])
    let degXSigmaRho = u16(u16(uint32(mu) - rho) + degSigmaRho)
    let wouldGrow = 0'u32 - ((u16(degSigmaMu - degXSigmaRho) shr 15) and 1)
    let promote = dNonzero and wouldGrow
    degSigma = degSigma xor (promote and (degXSigmaRho xor degSigma))
    for i in countdown(t, 1):
      xSigmaRho[i] = (promote and sigmaMu[i - 1]) xor (not promote and xSigmaRho[i - 1])
    degSigmaRho = degSigmaRho xor (promote and (degSigmaMu xor degSigmaRho))
    rho = rho xor (promote and (uint32(mu) xor rho))
    dRho = dRho xor (promote and (dMu xor dRho))
    if mu + 1 < 2 * t:
      dMu = syndromes[mu + 1]
      for i in 1 .. min(mu + 1, t):
        dMu = dMu xor gfMulC(sigma[i], syndromes[mu + 1 - i])

  rsCorrect(p, cdw, syndromes, sigma)

func rsCorrect(p: HqcParams, cdw: openArray[byte], syndromes, sigma: seq[uint32]): seq[byte] =
  ## Chien search and Forney's formula for the message positions, given the
  ## syndromes and the error locator polynomial. A position whose locator
  ## derivative vanishes is flagged but not corrected.
  let t = p.t
  var positions = newSeq[uint32](p.k)
  for i in 0 ..< p.k:
    positions[i] = isZero8(evalPoly(sigma, p.evalPow[i], t) and 0xff)

  # error values (Forney), with the denominators inverted in one batch
  var z = newSeq[uint32](t + 1)
  z[0] = 1
  for i in 0 ..< t:
    z[i + 1] = syndromes[i]
    for j in 0 ..< i:
      z[i + 1] = z[i + 1] xor gfMulC(sigma[j + 1], syndromes[i - 1 - j])
    z[i + 1] = z[i + 1] xor sigma[i + 1]
  var sigmaOdd = newSeq[uint32](t + 1)
  var i = 1
  while i <= t:
    sigmaOdd[i] = sigma[i]
    i += 2
  var numerator = newSeq[uint32](p.k)
  var denominator = newSeq[uint32](p.k)
  for i in 0 ..< p.k:
    numerator[i] = evalPoly(z, p.evalPow[i], t) and 0xff
    denominator[i] = evalPoly(sigmaOdd, p.evalPow[i], t) and 0xff
  var prefix = newSeq[uint32](p.k)
  var acc = 1'u32
  for i in 0 ..< p.k:
    let safe = denominator[i] or isZero8(denominator[i])
    prefix[i] = acc
    acc = gfMulC(acc, safe)
  let invAll = gfInverse(acc)
  var inverse = newSeq[uint32](p.k)
  var suffix = 1'u32
  for i in countdown(p.k - 1, 0):
    let safe = denominator[i] or isZero8(denominator[i])
    inverse[i] = gfMulC(gfMulC(prefix[i], suffix), invAll)
    suffix = gfMulC(suffix, safe)
  result = newSeq[byte](p.k)
  for i in 0 ..< p.k:
    let valid = nonzeroMask(positions[i]) and nonzeroMask(denominator[i])
    let corr = valid and gfMulC(numerator[i], inverse[i])
    result[i] = cdw[i + p.n1 - p.k] xor byte(corr and 0xff)

func mask0(x: uint32): uint32 {.inline.} = 0'u32 - (x and 1)

func rmEncodeByte(m: uint32): array[4, uint32] =
  var w = mask0(m shr 7)
  w = w xor (mask0(m shr 0) and 0x55555555'u32)
  w = w xor (mask0(m shr 1) and 0x33333333'u32)
  w = w xor (mask0(m shr 2) and 0x0f0f0f0f'u32)
  w = w xor (mask0(m shr 3) and 0xff00ff00'u32)
  w = w xor (mask0(m shr 4) and 0xffff0000'u32)
  result[0] = w
  w = w xor mask0(m shr 5)
  result[1] = w
  w = w xor mask0(m shr 6)
  result[3] = w
  w = w xor mask0(m shr 5)
  result[2] = w

func rmEncode(p: HqcParams, msg: openArray[byte]): seq[byte] =
  let mult = p.n2 div 128
  result = newSeq[byte](p.n1 * mult * 16)
  for i in 0 ..< p.n1:
    let cw = rmEncodeByte(uint32(msg[i]))
    for c in 0 ..< mult:
      for part in 0 ..< 4:
        for b in 0 ..< 4:
          result[(i * mult + c) * 16 + 4 * part + b] = byte((cw[part] shr (8 * b)) and 0xff)

func rmDecode(p: HqcParams, cdw: openArray[byte]): seq[byte] =
  let mult = p.n2 div 128
  result = newSeq[byte](p.n1)
  for i in 0 ..< p.n1:
    var a: array[128, int32]
    var b: array[128, int32]
    for c in 0 ..< mult:
      for part in 0 ..< 4:
        let off = (i * mult + c) * 16 + 4 * part
        let word = uint32(cdw[off]) or (uint32(cdw[off + 1]) shl 8) or
                   (uint32(cdw[off + 2]) shl 16) or (uint32(cdw[off + 3]) shl 24)
        for bit in 0 ..< 32:
          let v = int32((word shr uint32(bit xor 7)) and 1)
          if c == 0: a[part * 32 + bit] = v else: a[part * 32 + bit] += v
    for _ in 0 ..< 7:
      for j in 0 ..< 64:
        b[j] = a[2 * j] + a[2 * j + 1]
        b[j + 64] = a[2 * j] - a[2 * j + 1]
      swap(a, b)
    a[0] -= int32(64 * mult)
    var peakAbs = 0'i32
    var peakValue = 0'i32
    var peakPos = 0'i32
    for j in 0 ..< 128:
      let tv = a[j]
      let posMask = 0'i32 - int32(uint32(0'i32 - tv) shr 31)
      let absolute = (posMask and tv) or (not posMask and (0'i32 - tv))
      let gt = 0'i32 - int32(uint32(peakAbs - absolute) shr 31)
      peakValue = (gt and tv) or (not gt and peakValue)
      peakPos = (gt and int32(j)) or (not gt and peakPos)
      peakAbs = (gt and absolute) or (not gt and peakAbs)
    peakPos = peakPos or (128'i32 * int32(uint32(0'i32 - peakValue) shr 31))
    result[i] = byte(peakPos and 0xff)

func codeEncode(p: HqcParams, msg: openArray[byte]): seq[byte] =
  rmEncode(p, rsEncode(p, msg))

func codeDecode(p: HqcParams, cdw: openArray[byte]): seq[byte] =
  rsDecode(p, rmDecode(p, cdw))

func toWords(b: openArray[byte], words: int): seq[uint64] =
  result = newSeq[uint64](words)
  for i in 0 ..< b.len:
    result[i shr 3] = result[i shr 3] or (uint64(b[i]) shl (8 * (i and 7)))

func toBytes(v: openArray[uint64], count: int): seq[byte] =
  result = newSeq[byte](count)
  for i in 0 ..< count:
    result[i] = byte((v[i shr 3] shr (8 * (i and 7))) and 0xff)

func clmul(a, b: openArray[uint64]): seq[uint64] =
  ## Carry-less product of two equal-length word vectors: schoolbook below 16
  ## words, Karatsuba above. The control flow depends only on the length.
  let n = a.len
  result = newSeq[uint64](2 * n)
  if n <= 16:
    for i in 0 ..< n:
      let ai = a[i]
      for bit in 0 ..< 64:
        let mask = 0'u64 - ((ai shr uint64(bit)) and 1)
        if bit == 0:
          for j in 0 ..< n: result[i + j] = result[i + j] xor (b[j] and mask)
        else:
          for j in 0 ..< n:
            result[i + j] = result[i + j] xor ((b[j] shl uint64(bit)) and mask)
            result[i + j + 1] = result[i + j + 1] xor ((b[j] shr uint64(64 - bit)) and mask)
    return
  let m = n shr 1
  let n0 = m
  let n1 = n - m
  let z0 = clmul(a.toOpenArray(0, n0 - 1), b.toOpenArray(0, n0 - 1))
  let z2 = clmul(a.toOpenArray(m, n - 1), b.toOpenArray(m, n - 1))
  var ta = newSeq[uint64](n1)
  var tb = newSeq[uint64](n1)
  for i in 0 ..< n1:
    ta[i] = (if i < n0: a[i] else: 0'u64) xor a[m + i]
    tb[i] = (if i < n0: b[i] else: 0'u64) xor b[m + i]
  let zmid = clmul(ta, tb)
  for i in 0 ..< 2 * n0: result[i] = result[i] xor z0[i]
  for i in 0 ..< 2 * n1: result[2 * m + i] = result[2 * m + i] xor z2[i]
  for i in 0 ..< 2 * n1:
    let z0i = if i < 2 * n0: z0[i] else: 0'u64
    result[m + i] = result[m + i] xor zmid[i] xor z0i xor z2[i]

func vectMul(p: HqcParams, a, b: openArray[uint64]): seq[uint64] =
  ## Product modulo x^n - 1.
  let w = p.vecNWords
  let full = clmul(a, b)
  let sh = uint64(p.n and 63)
  result = newSeq[uint64](w)
  for i in 0 ..< w:
    result[i] = full[i] xor (full[i + w - 1] shr sh) xor (full[i + w] shl (64 - sh))
  result[w - 1] = result[w - 1] and ((1'u64 shl sh) - 1)

func truncated(p: HqcParams, v: seq[uint64]): seq[uint64] =
  ## The first n1*n2 bits as vecN1N2Words words.
  result = v[0 ..< p.vecN1N2Words]

func xorWords(a, b: openArray[uint64]): seq[uint64] =
  result = newSeq[uint64](a.len)
  for i in 0 ..< a.len: result[i] = a[i] xor b[i]

func barrett(p: HqcParams, x: uint32): uint32 =
  let q = (uint64(x) * p.mu) shr 32
  var r = x - uint32((q * uint64(p.n)) and 0xffffffff'u64)
  let flag = ((r - uint32(p.n)) shr 31) xor 1
  r -= (0'u32 - flag) and uint32(p.n)
  r

func rejectionAccepts(p: HqcParams, cand: uint32): uint32 {.inline.} =
  ## 1 if the 24-bit candidate is below the threshold floor(2^24 / n) * n, which
  ## keeps the reduction modulo n unbiased.
  (cand - p.threshold) shr 31

func support1(p: HqcParams, xof: var Sponge, weight: int): seq[uint32] =
  ## Uniform distinct positions in [0, n) by rejection sampling; used for the
  ## secret key vectors.
  result = newSeq[uint32](weight)
  var i = 0
  while i < weight:
    var rb: array[3, byte]
    xof.squeeze(rb)
    var cand = uint32(rb[0]) or (uint32(rb[1]) shl 8) or (uint32(rb[2]) shl 16)
    var accept = rejectionAccepts(p, cand)
    cand = barrett(p, cand)
    var found = 0'u32
    for j in 0 ..< i:
      let d = result[j] xor cand
      found = found or (1 xor (((d or (0'u32 - d)) shr 31) and 1))
    accept = accept and (found xor 1)
    result[i] = cand
    i += int(accept)

func support2(p: HqcParams, xof: var Sponge, weight: int): seq[uint32] =
  ## Positions from one fixed-length read, duplicates replaced, as in the
  ## sampler used during encryption.
  var raw = newSeq[byte](4 * weight)
  xof.squeeze(raw)
  result = newSeq[uint32](weight)
  for i in 0 ..< weight:
    let buff = uint64(raw[4 * i]) or (uint64(raw[4 * i + 1]) shl 8) or
               (uint64(raw[4 * i + 2]) shl 16) or (uint64(raw[4 * i + 3]) shl 24)
    result[i] = uint32(i) + uint32((buff * uint64(p.n - i)) shr 32)
  for i in countdown(weight - 2, 0):
    var found = 0'u32
    for j in i + 1 ..< weight:
      let d = result[j] xor result[i]
      found = found or (1 xor (((d or (0'u32 - d)) shr 31) and 1))
    let mask = 0'u32 - found
    result[i] = (mask and uint32(i)) xor (not mask and result[i])

func supportToVector(p: HqcParams, support: seq[uint32]): seq[uint64] =
  let w = p.vecNWords
  result = newSeq[uint64](w)
  var idx = newSeq[uint32](support.len)
  var bits = newSeq[uint64](support.len)
  for i in 0 ..< support.len:
    idx[i] = support[i] shr 6
    bits[i] = 1'u64 shl uint64(support[i] and 63)
  for i in 0 ..< w:
    var val = 0'u64
    for j in 0 ..< support.len:
      let d = uint32(i) - idx[j]
      let eq = 1'u32 xor ((d or (0'u32 - d)) shr 31)
      val = val or (bits[j] and (0'u64 - uint64(eq)))
    result[i] = result[i] or val

func randomVector(p: HqcParams, xof: var Sponge): seq[uint64] =
  var raw = newSeq[byte](p.vecNBytes)
  xof.squeeze(raw)
  result = toWords(raw, p.vecNWords)
  result[p.vecNWords - 1] = result[p.vecNWords - 1] and ((1'u64 shl uint64(p.n and 63)) - 1)

func shakeSponge(seed: openArray[byte]): Sponge =
  result = initShake256()
  result.absorb(seed)

func hashH(ek: openArray[byte]): array[32, byte] = sha3_256(@ek & @[1'u8])

func hashG(h, m, salt: openArray[byte]): array[64, byte] =
  sha3_512(@h & @m & @salt & @[0'u8])

func hashI(seed: openArray[byte]): array[64, byte] = sha3_512(@seed & @[2'u8])

func hashJ(h, sigma, u, v, salt: openArray[byte]): array[32, byte] =
  sha3_256(@h & @sigma & @u & @v & @salt & @[3'u8])

func pkeKeyGen(p: HqcParams, seedPke: openArray[byte]): tuple[ek, dk: seq[byte]] =
  var kp = hashI(seedPke)
  var seedDk = kp[0 ..< SeedBytes]
  let seedEk = kp[SeedBytes ..< 2 * SeedBytes]
  var dkXof = shakeSponge(seedDk)
  var y = supportToVector(p, support1(p, dkXof, p.omega))
  var x = supportToVector(p, support1(p, dkXof, p.omega))
  defer:
    wipe(kp)
    wipe(seedDk)
    wipe(y)
    wipe(x)
  var ekXof = shakeSponge(seedEk)
  let h = randomVector(p, ekXof)
  let s = xorWords(x, vectMul(p, y, h))
  result.ek = @seedEk & toBytes(s, p.vecNBytes)
  result.dk = @seedDk

func pkeEncrypt(p: HqcParams, ek, m, theta: openArray[byte]): tuple[u, v: seq[uint64]] =
  var xof = shakeSponge(theta)
  var ekXof = shakeSponge(ek[0 ..< SeedBytes])
  let h = randomVector(p, ekXof)
  let s = toWords(ek[SeedBytes ..< ek.len], p.vecNWords)
  var r2 = supportToVector(p, support2(p, xof, p.omegaR))
  var e = supportToVector(p, support2(p, xof, p.omegaR))
  var r1 = supportToVector(p, support2(p, xof, p.omegaR))
  defer:
    wipe(r2)
    wipe(e)
    wipe(r1)
  result.u = xorWords(r1, vectMul(p, r2, h))
  var cw = toWords(codeEncode(p, m), p.vecN1N2Words)
  var tmp = truncated(p, xorWords(e, vectMul(p, r2, s)))
  result.v = xorWords(cw, tmp)
  wipe(cw)
  wipe(tmp)

func pkeDecrypt(p: HqcParams, dk: openArray[byte], u, v: seq[uint64]): seq[byte] =
  var xof = shakeSponge(dk)
  var y = supportToVector(p, support1(p, xof, p.omega))
  var tmp1 = truncated(p, vectMul(p, y, u))
  var tmp2 = xorWords(v, tmp1)
  var cdw = toBytes(tmp2, p.vecN1N2Bytes)
  result = codeDecode(p, cdw)
  wipe(y)
  wipe(tmp1)
  wipe(tmp2)
  wipe(cdw)

func keyGenDerand*(p: HqcParams, seed: openArray[byte]): tuple[publicKey, privateKey: seq[byte]] =
  ## Key pair from a 32-byte seed. Use `keyGen` unless you need reproducible keys.
  if seed.len != SeedBytes:
    raise newException(HqcError, "the seed must be 32 bytes")
  var xof = shakeSponge(@seed & @[byte(p.k)])
  var seedPke = newSeq[byte](SeedBytes)
  xof.squeeze(seedPke)
  var pair = pkeKeyGen(p, seedPke)
  result.publicKey = pair.ek
  result.privateKey = @seed
  wipe(seedPke)
  wipe(pair.dk)

proc keyGen*(p: HqcParams): tuple[publicKey, privateKey: seq[byte]] =
  var seed = randomBytes(SeedBytes)
  result = keyGenDerand(p, seed)
  wipe(seed)

func ctToVectors(p: HqcParams, ct: openArray[byte]): tuple[u, v: seq[uint64], salt: seq[byte]] =
  let nb = p.vecNBytes
  let vb = p.vecN1N2Bytes
  result.u = toWords(ct[0 ..< nb], p.vecNWords)
  result.v = toWords(ct[nb ..< nb + vb], p.vecN1N2Words)
  result.salt = @(ct[nb + vb ..< ct.len])

func encapsDerand*(p: HqcParams, publicKey, randomness: openArray[byte]):
    tuple[ciphertext, sharedSecret: seq[byte]] =
  ## Encapsulation from `m || salt` (k + 16 bytes). Use `encaps` unless you need
  ## reproducible output.
  if publicKey.len != p.publicKeyBytes:
    raise newException(HqcError, "public key has the wrong length")
  if randomness.len != p.k + SaltBytes:
    raise newException(HqcError, "randomness has the wrong length")
  var m = randomness[0 ..< p.k]
  let salt = randomness[p.k ..< randomness.len]
  var kt = hashG(hashH(publicKey), m, salt)
  var theta = kt[32 ..< 64]
  let (u, v) = pkeEncrypt(p, publicKey, m, theta)
  result.ciphertext = toBytes(u, p.vecNBytes) & toBytes(v, p.vecN1N2Bytes) & @salt
  result.sharedSecret = @(kt[0 ..< 32])
  wipe(m)
  wipe(kt)
  wipe(theta)

proc encaps*(p: HqcParams, publicKey: openArray[byte]): tuple[ciphertext, sharedSecret: seq[byte]] =
  var randomness = randomBytes(p.k + SaltBytes)
  result = encapsDerand(p, publicKey, randomness)
  wipe(randomness)

func decaps*(p: HqcParams, privateKey, ciphertext: openArray[byte]): seq[byte] =
  ## Always returns a 32-byte shared secret. A ciphertext that does not match
  ## yields a key derived from the secret seed and the ciphertext (implicit
  ## rejection), chosen in constant time, so a modified ciphertext gives an
  ## unrelated secret and no error.
  if privateKey.len != SeedBytes:
    raise newException(HqcError, "private key has the wrong length")
  if ciphertext.len != p.ciphertextBytes:
    raise newException(HqcError, "ciphertext has the wrong length")
  var xof = shakeSponge(@privateKey & @[byte(p.k)])
  var stream = newSeq[byte](SeedBytes + p.k)
  xof.squeeze(stream)
  var seedPke = stream[0 ..< SeedBytes]
  var sigma = stream[SeedBytes ..< stream.len]
  var pair = pkeKeyGen(p, seedPke)
  let ek = pair.ek
  var kt: array[64, byte]
  var mPrime: seq[byte]
  var kBar: array[32, byte]
  defer:
    wipe(stream)
    wipe(seedPke)
    wipe(sigma)
    wipe(pair.dk)
    wipe(kt)
    wipe(mPrime)
    wipe(kBar)

  let (u, v, salt) = ctToVectors(p, ciphertext)
  mPrime = pkeDecrypt(p, pair.dk, u, v)
  let hEk = hashH(ek)
  kt = hashG(hEk, mPrime, salt)
  var theta = kt[32 ..< 64]
  defer: wipe(theta)
  let (u2, v2) = pkeEncrypt(p, ek, mPrime, theta)
  let nb = p.vecNBytes
  let vb = p.vecN1N2Bytes
  kBar = hashJ(hEk, sigma, ciphertext[0 ..< nb], ciphertext[nb ..< nb + vb], salt)

  var diff = 0'u32
  let u2b = toBytes(u2, nb)
  let v2b = toBytes(v2, vb)
  for i in 0 ..< nb: diff = diff or uint32(ciphertext[i] xor u2b[i])
  for i in 0 ..< vb: diff = diff or uint32(ciphertext[nb + i] xor v2b[i])
  let ok = 0'u32 - (1'u32 xor (((diff or (0'u32 - diff)) shr 31) and 1))
  result = newSeq[byte](32)
  for i in 0 ..< 32:
    result[i] = byte((uint32(kt[i]) and ok) xor (uint32(kBar[i]) and not ok))
