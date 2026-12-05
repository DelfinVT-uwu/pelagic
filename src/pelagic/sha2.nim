## SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224 and SHA-512/256 (FIPS 180-4).
##
## The round constants and initial hash values are derived from the fractional
## parts of the square and cube roots of the first primes, as the standard
## defines them. Input length is public; nothing here depends on secret data
## for control flow or memory access.

const
  K256 = [
  0x428a2f98'u32, 0x71374491'u32, 0xb5c0fbcf'u32, 0xe9b5dba5'u32,
  0x3956c25b'u32, 0x59f111f1'u32, 0x923f82a4'u32, 0xab1c5ed5'u32,
  0xd807aa98'u32, 0x12835b01'u32, 0x243185be'u32, 0x550c7dc3'u32,
  0x72be5d74'u32, 0x80deb1fe'u32, 0x9bdc06a7'u32, 0xc19bf174'u32,
  0xe49b69c1'u32, 0xefbe4786'u32, 0x0fc19dc6'u32, 0x240ca1cc'u32,
  0x2de92c6f'u32, 0x4a7484aa'u32, 0x5cb0a9dc'u32, 0x76f988da'u32,
  0x983e5152'u32, 0xa831c66d'u32, 0xb00327c8'u32, 0xbf597fc7'u32,
  0xc6e00bf3'u32, 0xd5a79147'u32, 0x06ca6351'u32, 0x14292967'u32,
  0x27b70a85'u32, 0x2e1b2138'u32, 0x4d2c6dfc'u32, 0x53380d13'u32,
  0x650a7354'u32, 0x766a0abb'u32, 0x81c2c92e'u32, 0x92722c85'u32,
  0xa2bfe8a1'u32, 0xa81a664b'u32, 0xc24b8b70'u32, 0xc76c51a3'u32,
  0xd192e819'u32, 0xd6990624'u32, 0xf40e3585'u32, 0x106aa070'u32,
  0x19a4c116'u32, 0x1e376c08'u32, 0x2748774c'u32, 0x34b0bcb5'u32,
  0x391c0cb3'u32, 0x4ed8aa4a'u32, 0x5b9cca4f'u32, 0x682e6ff3'u32,
  0x748f82ee'u32, 0x78a5636f'u32, 0x84c87814'u32, 0x8cc70208'u32,
  0x90befffa'u32, 0xa4506ceb'u32, 0xbef9a3f7'u32, 0xc67178f2'u32]
  H256 = [
  0x6a09e667'u32, 0xbb67ae85'u32, 0x3c6ef372'u32, 0xa54ff53a'u32,
  0x510e527f'u32, 0x9b05688c'u32, 0x1f83d9ab'u32, 0x5be0cd19'u32]
  K512 = [
  0x428a2f98d728ae22'u64, 0x7137449123ef65cd'u64,
  0xb5c0fbcfec4d3b2f'u64, 0xe9b5dba58189dbbc'u64,
  0x3956c25bf348b538'u64, 0x59f111f1b605d019'u64,
  0x923f82a4af194f9b'u64, 0xab1c5ed5da6d8118'u64,
  0xd807aa98a3030242'u64, 0x12835b0145706fbe'u64,
  0x243185be4ee4b28c'u64, 0x550c7dc3d5ffb4e2'u64,
  0x72be5d74f27b896f'u64, 0x80deb1fe3b1696b1'u64,
  0x9bdc06a725c71235'u64, 0xc19bf174cf692694'u64,
  0xe49b69c19ef14ad2'u64, 0xefbe4786384f25e3'u64,
  0x0fc19dc68b8cd5b5'u64, 0x240ca1cc77ac9c65'u64,
  0x2de92c6f592b0275'u64, 0x4a7484aa6ea6e483'u64,
  0x5cb0a9dcbd41fbd4'u64, 0x76f988da831153b5'u64,
  0x983e5152ee66dfab'u64, 0xa831c66d2db43210'u64,
  0xb00327c898fb213f'u64, 0xbf597fc7beef0ee4'u64,
  0xc6e00bf33da88fc2'u64, 0xd5a79147930aa725'u64,
  0x06ca6351e003826f'u64, 0x142929670a0e6e70'u64,
  0x27b70a8546d22ffc'u64, 0x2e1b21385c26c926'u64,
  0x4d2c6dfc5ac42aed'u64, 0x53380d139d95b3df'u64,
  0x650a73548baf63de'u64, 0x766a0abb3c77b2a8'u64,
  0x81c2c92e47edaee6'u64, 0x92722c851482353b'u64,
  0xa2bfe8a14cf10364'u64, 0xa81a664bbc423001'u64,
  0xc24b8b70d0f89791'u64, 0xc76c51a30654be30'u64,
  0xd192e819d6ef5218'u64, 0xd69906245565a910'u64,
  0xf40e35855771202a'u64, 0x106aa07032bbd1b8'u64,
  0x19a4c116b8d2d0c8'u64, 0x1e376c085141ab53'u64,
  0x2748774cdf8eeb99'u64, 0x34b0bcb5e19b48a8'u64,
  0x391c0cb3c5c95a63'u64, 0x4ed8aa4ae3418acb'u64,
  0x5b9cca4f7763e373'u64, 0x682e6ff3d6b2b8a3'u64,
  0x748f82ee5defb2fc'u64, 0x78a5636f43172f60'u64,
  0x84c87814a1f0ab72'u64, 0x8cc702081a6439ec'u64,
  0x90befffa23631e28'u64, 0xa4506cebde82bde9'u64,
  0xbef9a3f7b2c67915'u64, 0xc67178f2e372532b'u64,
  0xca273eceea26619c'u64, 0xd186b8c721c0c207'u64,
  0xeada7dd6cde0eb1e'u64, 0xf57d4f7fee6ed178'u64,
  0x06f067aa72176fba'u64, 0x0a637dc5a2c898a6'u64,
  0x113f9804bef90dae'u64, 0x1b710b35131c471b'u64,
  0x28db77f523047d84'u64, 0x32caab7b40c72493'u64,
  0x3c9ebe0a15c9bebc'u64, 0x431d67c49c100d4c'u64,
  0x4cc5d4becb3e42b6'u64, 0x597f299cfc657e2a'u64,
  0x5fcb6fab3ad6faec'u64, 0x6c44198c4a475817'u64]
  H512 = [
  0x6a09e667f3bcc908'u64, 0xbb67ae8584caa73b'u64,
  0x3c6ef372fe94f82b'u64, 0xa54ff53a5f1d36f1'u64,
  0x510e527fade682d1'u64, 0x9b05688c2b3e6c1f'u64,
  0x1f83d9abfb41bd6b'u64, 0x5be0cd19137e2179'u64]

  # Square roots of the 9th to 16th primes, as for the other initial values;
  # SHA-224 uses the low 32 bits of each SHA-384 word.
  H384 = [
    0xcbbb9d5dc1059ed8'u64, 0x629a292a367cd507'u64,
    0x9159015a3070dd17'u64, 0x152fecd8f70e5939'u64,
    0x67332667ffc00b31'u64, 0x8eb44a8768581511'u64,
    0xdb0c2e0d64f98fa7'u64, 0x47b5481dbefa4fa4'u64]
  H224 = [
    0xc1059ed8'u32, 0x367cd507'u32, 0x3070dd17'u32, 0xf70e5939'u32,
    0xffc00b31'u32, 0x68581511'u32, 0x64f98fa7'u32, 0xbefa4fa4'u32]

import ./[wipe, simd]

type
  Sha256* = object
    state: array[8, uint32]
    buf: array[64, byte]
    used: int
    total: uint64

  Sha512* = object
    state: array[8, uint64]
    buf: array[128, byte]
    used: int
    total: uint64

proc `=destroy`*(c: Sha256) =
  ## The buffer may hold a key or a secret message block; see `Sponge`.
  wipe(addr c, sizeof(Sha256))

proc `=destroy`*(c: Sha512) =
  wipe(addr c, sizeof(Sha512))

template rotr(x: uint32, n: static int): uint32 = (x shr n) or (x shl (32 - n))
template rotr(x: uint64, n: static int): uint64 = (x shr n) or (x shl (64 - n))

func loadBe32(b: openArray[byte], i: int): uint32 =
  (uint32(b[i]) shl 24) or (uint32(b[i + 1]) shl 16) or
    (uint32(b[i + 2]) shl 8) or uint32(b[i + 3])

func loadBe64(b: openArray[byte], i: int): uint64 =
  (uint64(loadBe32(b, i)) shl 32) or uint64(loadBe32(b, i + 4))

func storeBe32(b: var openArray[byte], i: int, v: uint32) =
  for k in 0 ..< 4:
    b[i + k] = byte(v shr (24 - 8 * k))

func storeBe64(b: var openArray[byte], i: int, v: uint64) =
  for k in 0 ..< 8:
    b[i + k] = byte(v shr (56 - 8 * k))

func compress(h: var array[8, uint32], blk: openArray[byte]) =
  var w: array[64, uint32]
  for i in 0 ..< 16:
    w[i] = loadBe32(blk, 4 * i)
  for i in 16 ..< 64:
    let s0 = rotr(w[i - 15], 7) xor rotr(w[i - 15], 18) xor (w[i - 15] shr 3)
    let s1 = rotr(w[i - 2], 17) xor rotr(w[i - 2], 19) xor (w[i - 2] shr 10)
    w[i] = w[i - 16] + s0 + w[i - 7] + s1
  var a = h[0]; var b = h[1]; var c = h[2]; var d = h[3]
  var e = h[4]; var f = h[5]; var g = h[6]; var hh = h[7]
  template round(a, b, c, d, e, f, g, hh: var uint32, i: int) =
    let t1 = hh + (rotr(e, 6) xor rotr(e, 11) xor rotr(e, 25)) +
      ((e and f) xor (not e and g)) + K256[i] + w[i]
    let t2 = (rotr(a, 2) xor rotr(a, 13) xor rotr(a, 22)) +
      ((a and b) xor (a and c) xor (b and c))
    d += t1
    hh = t1 + t2
  for i in countup(0, 63, 8):
    round(a, b, c, d, e, f, g, hh, i)
    round(hh, a, b, c, d, e, f, g, i + 1)
    round(g, hh, a, b, c, d, e, f, i + 2)
    round(f, g, hh, a, b, c, d, e, i + 3)
    round(e, f, g, hh, a, b, c, d, i + 4)
    round(d, e, f, g, hh, a, b, c, i + 5)
    round(c, d, e, f, g, hh, a, b, i + 6)
    round(b, c, d, e, f, g, hh, a, i + 7)
  h[0] += a; h[1] += b; h[2] += c; h[3] += d
  h[4] += e; h[5] += f; h[6] += g; h[7] += hh

func compress(h: var array[8, uint64], blk: openArray[byte]) =
  when simdBuild:
    if hasFeatures(FeatBmi):
      sha512BlocksRaw(addr h[0], unsafeAddr blk[0], 1)
      return
  var w: array[80, uint64]
  for i in 0 ..< 16:
    w[i] = loadBe64(blk, 8 * i)
  for i in 16 ..< 80:
    let s0 = rotr(w[i - 15], 1) xor rotr(w[i - 15], 8) xor (w[i - 15] shr 7)
    let s1 = rotr(w[i - 2], 19) xor rotr(w[i - 2], 61) xor (w[i - 2] shr 6)
    w[i] = w[i - 16] + s0 + w[i - 7] + s1
  var a = h[0]; var b = h[1]; var c = h[2]; var d = h[3]
  var e = h[4]; var f = h[5]; var g = h[6]; var hh = h[7]
  template round(a, b, c, d, e, f, g, hh: var uint64, i: int) =
    let t1 = hh + (rotr(e, 14) xor rotr(e, 18) xor rotr(e, 41)) +
      ((e and f) xor (not e and g)) + K512[i] + w[i]
    let t2 = (rotr(a, 28) xor rotr(a, 34) xor rotr(a, 39)) +
      ((a and b) xor (a and c) xor (b and c))
    d += t1
    hh = t1 + t2
  for i in countup(0, 79, 8):
    round(a, b, c, d, e, f, g, hh, i)
    round(hh, a, b, c, d, e, f, g, i + 1)
    round(g, hh, a, b, c, d, e, f, i + 2)
    round(f, g, hh, a, b, c, d, e, i + 3)
    round(e, f, g, hh, a, b, c, d, i + 4)
    round(d, e, f, g, hh, a, b, c, i + 5)
    round(c, d, e, f, g, hh, a, b, i + 6)
    round(b, c, d, e, f, g, hh, a, i + 7)
  h[0] += a; h[1] += b; h[2] += c; h[3] += d
  h[4] += e; h[5] += f; h[6] += g; h[7] += hh

func initSha256*(): Sha256 = Sha256(state: H256)
func initSha512*(): Sha512 = Sha512(state: H512)
func initSha224(): Sha256 = Sha256(state: H224)
func initSha384(): Sha512 = Sha512(state: H384)

func compressMany(h: var array[8, uint32], data: openArray[byte], start, count: int) =
  when simdBuild:
    if count > 0 and hasFeatures(FeatSha or FeatSsse3 or FeatSse41):
      shaBlocksRaw(addr h[0], unsafeAddr data[start], csize_t(count))
      return
  for b in 0 ..< count:
    compress(h, data.toOpenArray(start + 64 * b, start + 64 * b + 63))

func compressMany(h: var array[8, uint64], data: openArray[byte], start, count: int) =
  when simdBuild:
    if count > 0 and hasFeatures(FeatBmi):
      sha512BlocksRaw(addr h[0], unsafeAddr data[start], csize_t(count))
      return
  for b in 0 ..< count:
    compress(h, data.toOpenArray(start + 128 * b, start + 128 * b + 127))

template feed(ctx, data, blockLen: untyped) =
  let n = data.len
  var i = 0
  if ctx.used > 0:
    while i < n and ctx.used < blockLen:
      ctx.buf[ctx.used] = data[i]
      inc ctx.used
      inc i
    if ctx.used == blockLen:
      compress(ctx.state, ctx.buf)
      ctx.used = 0
  let whole = (n - i) div blockLen
  if whole > 0:
    compressMany(ctx.state, data, i, whole)
    i += whole * blockLen
  while i < n:
    ctx.buf[ctx.used] = data[i]
    inc ctx.used
    inc i
  ctx.total += uint64(n)

func update*(ctx: var Sha256, data: openArray[byte]) = feed(ctx, data, 64)
func update*(ctx: var Sha512, data: openArray[byte]) = feed(ctx, data, 128)

func update*(ctx: var (Sha256 | Sha512), data: string) =
  for c in data:
    ctx.update([byte(c)])

func finish*(ctx: var Sha256): array[32, byte] =
  ## Completes the hash. The context must not be updated afterwards.
  let bits = ctx.total shl 3
  var pad: array[72, byte]
  pad[0] = 0x80
  let zeros = (if ctx.used < 56: 55 - ctx.used else: 119 - ctx.used)
  storeBe64(pad, 1 + zeros, bits)
  ctx.update(pad.toOpenArray(0, 8 + zeros))
  for i in 0 ..< 8:
    storeBe32(result, 4 * i, ctx.state[i])

func finish*(ctx: var Sha512): array[64, byte] =
  ## Completes the hash. The context must not be updated afterwards.
  let bitsLow = ctx.total shl 3
  let bitsHigh = ctx.total shr 61
  var pad: array[144, byte]
  pad[0] = 0x80
  let zeros = (if ctx.used < 112: 111 - ctx.used else: 239 - ctx.used)
  storeBe64(pad, 1 + zeros, bitsHigh)
  storeBe64(pad, 9 + zeros, bitsLow)
  ctx.update(pad.toOpenArray(0, 16 + zeros))
  for i in 0 ..< 8:
    storeBe64(result, 8 * i, ctx.state[i])

func sha256*(data: openArray[byte]): array[32, byte] =
  var ctx = initSha256()
  ctx.update(data)
  ctx.finish()

func sha512*(data: openArray[byte]): array[64, byte] =
  var ctx = initSha512()
  ctx.update(data)
  ctx.finish()

func truncated[N: static int](full: openArray[byte]): array[N, byte] =
  for i in 0 ..< N: result[i] = full[i]

func sha224*(data: openArray[byte]): array[28, byte] =
  var ctx = initSha224()
  ctx.update(data)
  truncated[28](ctx.finish())

func sha384*(data: openArray[byte]): array[48, byte] =
  var ctx = initSha384()
  ctx.update(data)
  truncated[48](ctx.finish())

func initSha512t(bits: int): Sha512 =
  ## SHA-512/t generation function (FIPS 180-4, section 5.3.6): the initial
  ## value is SHA-512, with its own IV xored with 0xa5a5a5a5a5a5a5a5, applied
  ## to the string "SHA-512/t".
  var gen = Sha512(state: H512)
  for i in 0 ..< 8: gen.state[i] = gen.state[i] xor 0xa5a5a5a5a5a5a5a5'u64
  gen.update("SHA-512/" & $bits)
  let iv = gen.finish()
  for i in 0 ..< 8: result.state[i] = loadBe64(iv, 8 * i)

func sha512_224*(data: openArray[byte]): array[28, byte] =
  var ctx = initSha512t(224)
  ctx.update(data)
  truncated[28](ctx.finish())

func sha512_256*(data: openArray[byte]): array[32, byte] =
  var ctx = initSha512t(256)
  ctx.update(data)
  truncated[32](ctx.finish())
