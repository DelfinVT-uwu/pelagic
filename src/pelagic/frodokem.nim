## FrodoKEM-640, -976 and -1344, with SHAKE or AES matrix generation. A key
## encapsulation mechanism whose security rests on the plain Learning With
## Errors problem, with no ring or module structure: slower and larger than
## ML-KEM, in exchange for fewer structural assumptions. Standard FrodoKEM, with
## the salt that makes a key safe for many ciphertexts.
##
## The matrix arithmetic, sampling and encoding follow the reference
## implementation of Microsoft's PQCrypto-LWEKE (MIT licence). Both matrix
## generators are supported: SHAKE128 (`Frodo640` ...) and AES-128
## (`Frodo640Aes` ...). The ephemeral eFrodoKEM is not implemented.
##
## All matrix arithmetic is modulo 2^16 and done on uint32 so that no signed
## overflow can occur; the result is reduced to q = 2^logq where it matters.

import ./[keccak, entropy, aes, wipe]

type
  FrodoParams* = object
    name*: string
    n*, logq, extractedBits: int
    keyBytes*: int
    cdf: seq[uint16]
    shake256: bool
    aesA: bool           # matrix A from AES-128 instead of SHAKE-128

  FrodoError* = object of CatchableError

const
  NBar = 8
  SeedABytes = 16

func aesVariant(p: FrodoParams, name: string): FrodoParams =
  result = p
  result.name = name
  result.aesA = true

const
  Frodo640* = FrodoParams(name: "FrodoKEM-640-SHAKE", n: 640, logq: 15, extractedBits: 2, keyBytes: 16,
    cdf: @[4643'u16, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767],
    shake256: false, aesA: false)
  Frodo976* = FrodoParams(name: "FrodoKEM-976-SHAKE", n: 976, logq: 16, extractedBits: 3, keyBytes: 24,
    cdf: @[5638'u16, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767],
    shake256: true, aesA: false)
  Frodo1344* = FrodoParams(name: "FrodoKEM-1344-SHAKE", n: 1344, logq: 16, extractedBits: 4, keyBytes: 32,
    cdf: @[9142'u16, 23462, 30338, 32361, 32725, 32765, 32767],
    shake256: true, aesA: false)

const
  Frodo640Aes* = aesVariant(Frodo640, "FrodoKEM-640-AES")
  Frodo976Aes* = aesVariant(Frodo976, "FrodoKEM-976-AES")
  Frodo1344Aes* = aesVariant(Frodo1344, "FrodoKEM-1344-AES")

func muBytes(p: FrodoParams): int = p.extractedBits * NBar * NBar div 8
func saltBytes(p: FrodoParams): int = 2 * p.keyBytes
func seedSeBytes(p: FrodoParams): int = 2 * p.keyBytes
func bBytes(p: FrodoParams): int = p.logq * p.n * NBar div 8
func cBytes(p: FrodoParams): int = p.logq * NBar * NBar div 8

func publicKeyBytes*(p: FrodoParams): int = SeedABytes + p.bBytes
func privateKeyBytes*(p: FrodoParams): int = p.keyBytes + p.publicKeyBytes + 2 * p.n * NBar + p.keyBytes
func ciphertextBytes*(p: FrodoParams): int = p.bBytes + p.cBytes + p.saltBytes
func sharedSecretBytes*(p: FrodoParams): int = p.keyBytes

func xof(p: FrodoParams, data: openArray[byte], outLen: int): seq[byte] =
  if p.shake256: shake256(data, outLen) else: shake128(data, outLen)

func qMask(p: FrodoParams): uint32 = (1'u32 shl p.logq) - 1

func samples(p: FrodoParams, bytes: openArray[byte], first, count: int): seq[uint16] =
  ## Noise samples from the CDF table, constant time in the random input: the
  ## low bit of each 16-bit word is the sign, the rest is compared against
  ## every table entry.
  result = newSeq[uint16](count)
  for i in 0 ..< count:
    let w = uint16(bytes[2 * (first + i)]) or (uint16(bytes[2 * (first + i) + 1]) shl 8)
    let prnd = uint32(w shr 1)
    let sign = uint32(w and 1)
    var sample = 0'u32
    for j in 0 ..< p.cdf.len - 1:
      sample += ((uint32(p.cdf[j]) - prnd) shr 31) and 1
    result[i] = uint16(((0'u32 - sign) xor sample) + sign)

func expandA(p: FrodoParams, seedA: openArray[byte]): seq[uint16] =
  ## The n x n matrix A, row-major. SHAKE variants: one SHAKE128 call per row
  ## on `i || seedA`. AES variants: AES-128 under `seedA` of the blocks
  ## `i || j || 0^96` for j in steps of 8, each giving eight entries.
  let n = p.n
  result = newSeq[uint16](n * n)
  if p.aesA:
    let key = expandKey(seedA)
    var plain = newSeq[byte](16 * (n div 8))
    for i in 0 ..< n:
      for b in 0 ..< n div 8:
        for k in 0 ..< 16: plain[16 * b + k] = 0
        plain[16 * b] = byte(i and 0xff)
        plain[16 * b + 1] = byte(i shr 8)
        plain[16 * b + 2] = byte((8 * b) and 0xff)
        plain[16 * b + 3] = byte((8 * b) shr 8)
      let row = ecbEncrypt(key, plain)
      for j in 0 ..< n:
        result[i * n + j] = uint16(row[2 * j]) or (uint16(row[2 * j + 1]) shl 8)
  else:
    var input = newSeq[byte](2 + SeedABytes)
    for k in 0 ..< SeedABytes: input[2 + k] = seedA[k]
    for i in 0 ..< n:
      input[0] = byte(i and 0xff)
      input[1] = byte(i shr 8)
      let row = shake128(input, 2 * n)
      for j in 0 ..< n:
        result[i * n + j] = uint16(row[2 * j]) or (uint16(row[2 * j + 1]) shl 8)

func pack(values: openArray[uint16], bits: int): seq[byte] =
  var acc = 0'u64
  var n = 0
  for v in values:
    acc = (acc shl bits) or (uint64(v) and ((1'u64 shl bits) - 1))
    n += bits
    while n >= 8:
      result.add byte((acc shr (n - 8)) and 0xff)
      n -= 8
      acc = acc and ((1'u64 shl n) - 1)

func unpack(data: openArray[byte], count, bits: int): seq[uint16] =
  result = newSeq[uint16](count)
  var acc = 0'u64
  var n = 0
  var pos = 0
  for i in 0 ..< count:
    while n < bits:
      acc = (acc shl 8) or uint64(data[pos])
      inc pos
      n += 8
    result[i] = uint16((acc shr (n - bits)) and ((1'u64 shl bits) - 1))
    n -= bits
    acc = acc and ((1'u64 shl n) - 1)

func keyEncode(p: FrodoParams, mu: openArray[byte]): array[NBar * NBar, uint16] =
  let b = p.extractedBits
  let mask = (1'u64 shl b) - 1
  for i in 0 ..< NBar * NBar div 8:
    var temp = 0'u64
    for j in 0 ..< b: temp = temp or (uint64(mu[i * b + j]) shl (8 * j))
    for j in 0 ..< 8:
      result[i * 8 + j] = uint16((temp and mask) shl (p.logq - b))
      temp = temp shr b

func keyDecode(p: FrodoParams, w: openArray[uint16]): seq[byte] =
  let b = p.extractedBits
  result = newSeq[byte](p.muBytes)
  for i in 0 ..< NBar * NBar div 8:
    var temp = 0'u64
    for j in 0 ..< 8:
      let v = ((uint32(w[i * 8 + j]) and p.qMask) + (1'u32 shl (p.logq - b - 1))) shr (p.logq - b)
      temp = temp or ((uint64(v) and ((1'u64 shl b) - 1)) shl (b * j))
    for j in 0 ..< b: result[i * b + j] = byte((temp shr (8 * j)) and 0xff)

func mulAddAS(p: FrodoParams, a: seq[uint16], s, e: seq[uint16]): seq[uint16] =
  ## A * S + E with A n x n and S stored as NBar rows of n (S transposed).
  let n = p.n
  result = e
  for i in 0 ..< n:
    for k in 0 ..< NBar:
      var sum = 0'u32
      for j in 0 ..< n: sum += uint32(a[i * n + j]) * uint32(s[k * n + j])
      result[i * NBar + k] = uint16(uint32(result[i * NBar + k]) + sum)

func mulAddSA(p: FrodoParams, a: seq[uint16], s, e: seq[uint16]): seq[uint16] =
  ## S' * A + E' with S' and the result stored as NBar rows of n.
  let n = p.n
  result = e
  for k in 0 ..< NBar:
    for j in 0 ..< n:
      let sj = uint32(s[k * n + j])
      for i in 0 ..< n:
        result[k * n + i] = uint16(uint32(result[k * n + i]) + uint32(a[j * n + i]) * sj)

func mulAddSB(p: FrodoParams, b, s, e: seq[uint16]): array[NBar * NBar, uint16] =
  ## S' * B + E'' (NBar x NBar), reduced modulo q.
  let n = p.n
  for k in 0 ..< NBar:
    for i in 0 ..< NBar:
      var sum = uint32(e[k * NBar + i])
      for j in 0 ..< n: sum += uint32(s[k * n + j]) * uint32(b[j * NBar + i])
      result[k * NBar + i] = uint16(sum and p.qMask)

func mulBS(p: FrodoParams, bp, s: seq[uint16]): array[NBar * NBar, uint16] =
  ## B' * S (NBar x NBar), reduced modulo q.
  let n = p.n
  for i in 0 ..< NBar:
    for j in 0 ..< NBar:
      var sum = 0'u32
      for k in 0 ..< n: sum += uint32(bp[i * n + k]) * uint32(s[j * n + k])
      result[i * NBar + j] = uint16(sum and p.qMask)

func ctDifferent(a, b: openArray[uint16]): uint32 =
  ## 0xffffffff if the arrays differ, 0 if they are equal; no early exit.
  var r = 0'u32
  for i in 0 ..< a.len: r = r or uint32(a[i] xor b[i])
  (0'u32 - ((r or (0'u32 - r)) shr 31))

func leBytes(v: openArray[uint16]): seq[byte] =
  for x in v:
    result.add byte(x and 0xff)
    result.add byte(x shr 8)

func keyGenDerand*(p: FrodoParams, randomness: openArray[byte]):
    tuple[publicKey, privateKey: seq[byte]] =
  ## Key pair from `s || seedSE || z`, which is `keyBytes + 2 * keyBytes + 16`
  ## bytes. Use `keyGen` unless you need reproducible keys.
  let kb = p.keyBytes
  if randomness.len != kb + p.seedSeBytes + SeedABytes:
    raise newException(FrodoError, "randomness has the wrong length")
  let n = p.n
  var s = randomness[0 ..< kb]
  var seedSe = randomness[kb ..< kb + p.seedSeBytes]
  let z = randomness[kb + p.seedSeBytes ..< randomness.len]
  let seedA = xof(p, z, SeedABytes)
  var seedInput = @[0x5f'u8] & seedSe
  var stream = xof(p, seedInput, 4 * n * NBar)
  var sMat = samples(p, stream, 0, n * NBar)
  var eMat = samples(p, stream, n * NBar, n * NBar)
  defer:
    wipe(s)
    wipe(seedSe)
    wipe(seedInput)
    wipe(stream)
    wipe(sMat)
    wipe(eMat)
  let bMat = mulAddAS(p, expandA(p, seedA), sMat, eMat)
  let publicKey = seedA & pack(bMat, p.logq)
  let pkh = xof(p, publicKey, kb)
  result.publicKey = publicKey
  result.privateKey = @s & publicKey & leBytes(sMat) & pkh

proc keyGen*(p: FrodoParams): tuple[publicKey, privateKey: seq[byte]] =
  var randomness = randomBytes(p.keyBytes + p.seedSeBytes + SeedABytes)
  result = keyGenDerand(p, randomness)
  wipe(randomness)

func derive(p: FrodoParams, pkh, mu, salt: openArray[byte]): tuple[seedSe, k: seq[byte]] =
  var input = @pkh & @mu & @salt
  var g = xof(p, input, p.seedSeBytes + p.keyBytes)
  result = (g[0 ..< p.seedSeBytes], g[p.seedSeBytes ..< g.len])
  wipe(input)
  wipe(g)

func encrypt(p: FrodoParams, publicKey, mu, seedSe: openArray[byte]):
    tuple[bp: seq[uint16], c: array[NBar * NBar, uint16]] =
  ## The deterministic encryption of mu under `publicKey`, used both to
  ## encapsulate and to re-encrypt while decapsulating.
  let n = p.n
  var input = @[0x96'u8] & @seedSe
  var stream = xof(p, input, (2 * n + NBar) * NBar * 2)
  var sp = samples(p, stream, 0, n * NBar)
  var ep = samples(p, stream, n * NBar, n * NBar)
  var epp = samples(p, stream, 2 * n * NBar, NBar * NBar)
  defer:
    wipe(input)
    wipe(stream)
    wipe(sp)
    wipe(ep)
    wipe(epp)
  let a = expandA(p, publicKey[0 ..< SeedABytes])
  result.bp = mulAddSA(p, a, sp, ep)
  let b = unpack(publicKey.toOpenArray(SeedABytes, publicKey.high), n * NBar, p.logq)
  let v = mulAddSB(p, b, sp, epp)
  let enc = keyEncode(p, mu)
  for i in 0 ..< NBar * NBar: result.c[i] = uint16((uint32(v[i]) + uint32(enc[i])) and p.qMask)

func encapsDerand*(p: FrodoParams, publicKey, randomness: openArray[byte]):
    tuple[ciphertext, sharedSecret: seq[byte]] =
  ## Encapsulation from `mu || salt` (`muBytes + 2 * keyBytes` bytes). Use
  ## `encaps` unless you need reproducible output.
  if publicKey.len != p.publicKeyBytes:
    raise newException(FrodoError, "public key has the wrong length")
  if randomness.len != p.muBytes + p.saltBytes:
    raise newException(FrodoError, "randomness has the wrong length")
  var mu = randomness[0 ..< p.muBytes]
  let salt = randomness[p.muBytes ..< randomness.len]
  var (seedSe, k) = derive(p, xof(p, publicKey, p.keyBytes), mu, salt)
  defer:
    wipe(mu)
    wipe(seedSe)
    wipe(k)
  let (bp, c) = encrypt(p, publicKey, mu, seedSe)
  result.ciphertext = pack(bp, p.logq) & pack(c, p.logq) & salt
  result.sharedSecret = xof(p, result.ciphertext & k, p.keyBytes)

proc encaps*(p: FrodoParams, publicKey: openArray[byte]): tuple[ciphertext, sharedSecret: seq[byte]] =
  var randomness = randomBytes(p.muBytes + p.saltBytes)
  result = encapsDerand(p, publicKey, randomness)
  wipe(randomness)

func decaps*(p: FrodoParams, privateKey, ciphertext: openArray[byte]): seq[byte] =
  ## Always returns a shared secret of `keyBytes` bytes. For a ciphertext that
  ## does not match, the secret is derived from the key's stored random value
  ## instead (implicit rejection), in constant time, so a modified ciphertext
  ## yields an unrelated secret and no error.
  if privateKey.len != p.privateKeyBytes:
    raise newException(FrodoError, "private key has the wrong length")
  if ciphertext.len != p.ciphertextBytes:
    raise newException(FrodoError, "ciphertext has the wrong length")
  let n = p.n
  let kb = p.keyBytes
  var sk = @privateKey
  var sRandom = sk[0 ..< kb]
  let publicKey = sk[kb ..< kb + p.publicKeyBytes]
  let sOff = kb + p.publicKeyBytes
  var sMat = newSeq[uint16](n * NBar)
  for i in 0 ..< n * NBar:
    sMat[i] = uint16(sk[sOff + 2 * i]) or (uint16(sk[sOff + 2 * i + 1]) shl 8)
  let pkh = sk[sOff + 2 * n * NBar ..< sk.len]

  let bp = unpack(ciphertext.toOpenArray(0, p.bBytes - 1), n * NBar, p.logq)
  let c = unpack(ciphertext.toOpenArray(p.bBytes, p.bBytes + p.cBytes - 1), NBar * NBar, p.logq)
  let salt = @(ciphertext.toOpenArray(p.bBytes + p.cBytes, ciphertext.high))
  var bs = mulBS(p, bp, sMat)
  var w: array[NBar * NBar, uint16]
  for i in 0 ..< NBar * NBar: w[i] = uint16((uint32(c[i]) - uint32(bs[i])) and p.qMask)
  var muPrime = keyDecode(p, w)

  var (seedSe, kPrime) = derive(p, pkh, muPrime, salt)
  let (bbp, cc) = encrypt(p, publicKey, muPrime, seedSe)
  var bbpReduced = bbp
  for i in 0 ..< bbpReduced.len: bbpReduced[i] = uint16(uint32(bbpReduced[i]) and p.qMask)
  let different = ctDifferent(bp, bbpReduced) or ctDifferent(c, cc)
  var chosen = newSeq[byte](kb)
  for i in 0 ..< kb:
    chosen[i] = byte((not different and uint32(kPrime[i])) or (different and uint32(sRandom[i])))
  result = xof(p, @ciphertext & chosen, kb)
  wipe(sk)
  wipe(sRandom)
  wipe(sMat)
  wipe(w)
  wipe(muPrime)
  wipe(seedSe)
  wipe(kPrime)
  wipe(chosen)
  wipe(bs)
