## BLAKE2b and BLAKE2s (RFC 7693), with optional keying (a MAC) and any digest
## length from 1 byte up to 64 (BLAKE2b) or 32 (BLAKE2s). Sequential mode only:
## no salt, personalization, tree hashing or parallelism.

import ./wipe

type
  Blake2Error* = object of CatchableError

  Blake2b* = object
    h: array[8, uint64]
    buf: array[128, byte]
    used: int
    t: uint64
    outLen: int

  Blake2s* = object
    h: array[8, uint32]
    buf: array[64, byte]
    used: int
    t: uint64
    outLen: int

proc `=destroy`*(c: Blake2b) =
  ## The buffer holds the key block of a keyed hash; see `Sponge`.
  wipe(addr c, sizeof(Blake2b))

proc `=destroy`*(c: Blake2s) =
  wipe(addr c, sizeof(Blake2s))

const
  Iv64 = [0x6a09e667f3bcc908'u64, 0xbb67ae8584caa73b'u64, 0x3c6ef372fe94f82b'u64,
          0xa54ff53a5f1d36f1'u64, 0x510e527fade682d1'u64, 0x9b05688c2b3e6c1f'u64,
          0x1f83d9abfb41bd6b'u64, 0x5be0cd19137e2179'u64]
  Iv32 = [0x6a09e667'u32, 0xbb67ae85'u32, 0x3c6ef372'u32, 0xa54ff53a'u32,
          0x510e527f'u32, 0x9b05688c'u32, 0x1f83d9ab'u32, 0x5be0cd19'u32]
  Sigma = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]]

template rotr(x: uint64, n: static int): uint64 = (x shr n) or (x shl (64 - n))
template rotr(x: uint32, n: static int): uint32 = (x shr n) or (x shl (32 - n))

func loadLe(b: openArray[byte], i: int, T: typedesc[uint64]): uint64 =
  for k in 0 ..< 8: result = result or (uint64(b[i + k]) shl (8 * k))

func loadLe(b: openArray[byte], i: int, T: typedesc[uint32]): uint32 =
  for k in 0 ..< 4: result = result or (uint32(b[i + k]) shl (8 * k))

func compress(h: var array[8, uint64], blk: openArray[byte], t: uint64, last: bool) =
  var m: array[16, uint64]
  for i in 0 ..< 16: m[i] = loadLe(blk, 8 * i, uint64)
  var v0 = h[0]; var v1 = h[1]; var v2 = h[2]; var v3 = h[3]
  var v4 = h[4]; var v5 = h[5]; var v6 = h[6]; var v7 = h[7]
  var v8 = Iv64[0]; var v9 = Iv64[1]; var v10 = Iv64[2]; var v11 = Iv64[3]
  var v12 = Iv64[4] xor t; var v13 = Iv64[5]
  var v14 = if last: not Iv64[6] else: Iv64[6]
  var v15 = Iv64[7]
  template g(a, b, c, d: untyped, x, y: uint64) =
    a = a + b + x
    d = rotr(d xor a, 32)
    c = c + d
    b = rotr(b xor c, 24)
    a = a + b + y
    d = rotr(d xor a, 16)
    c = c + d
    b = rotr(b xor c, 63)
  template round(r: static int) =
    const s = Sigma[r mod 10]
    g(v0, v4, v8, v12, m[s[0]], m[s[1]])
    g(v1, v5, v9, v13, m[s[2]], m[s[3]])
    g(v2, v6, v10, v14, m[s[4]], m[s[5]])
    g(v3, v7, v11, v15, m[s[6]], m[s[7]])
    g(v0, v5, v10, v15, m[s[8]], m[s[9]])
    g(v1, v6, v11, v12, m[s[10]], m[s[11]])
    g(v2, v7, v8, v13, m[s[12]], m[s[13]])
    g(v3, v4, v9, v14, m[s[14]], m[s[15]])
  round(0); round(1); round(2); round(3); round(4); round(5)
  round(6); round(7); round(8); round(9); round(10); round(11)
  h[0] = h[0] xor v0 xor v8; h[1] = h[1] xor v1 xor v9
  h[2] = h[2] xor v2 xor v10; h[3] = h[3] xor v3 xor v11
  h[4] = h[4] xor v4 xor v12; h[5] = h[5] xor v5 xor v13
  h[6] = h[6] xor v6 xor v14; h[7] = h[7] xor v7 xor v15

func compress(h: var array[8, uint32], blk: openArray[byte], t: uint64, last: bool) =
  var m: array[16, uint32]
  for i in 0 ..< 16: m[i] = loadLe(blk, 4 * i, uint32)
  var v: array[16, uint32]
  for i in 0 ..< 8:
    v[i] = h[i]
    v[8 + i] = Iv32[i]
  v[12] = v[12] xor uint32(t and 0xffffffff'u64)
  v[13] = v[13] xor uint32(t shr 32)
  if last: v[14] = not v[14]
  template g(a, b, c, d: int, x, y: uint32) =
    v[a] = v[a] + v[b] + x
    v[d] = rotr(v[d] xor v[a], 16)
    v[c] = v[c] + v[d]
    v[b] = rotr(v[b] xor v[c], 12)
    v[a] = v[a] + v[b] + y
    v[d] = rotr(v[d] xor v[a], 8)
    v[c] = v[c] + v[d]
    v[b] = rotr(v[b] xor v[c], 7)
  for r in 0 ..< 10:
    let s = Sigma[r]
    g(0, 4, 8, 12, m[s[0]], m[s[1]])
    g(1, 5, 9, 13, m[s[2]], m[s[3]])
    g(2, 6, 10, 14, m[s[4]], m[s[5]])
    g(3, 7, 11, 15, m[s[6]], m[s[7]])
    g(0, 5, 10, 15, m[s[8]], m[s[9]])
    g(1, 6, 11, 12, m[s[10]], m[s[11]])
    g(2, 7, 8, 13, m[s[12]], m[s[13]])
    g(3, 4, 9, 14, m[s[14]], m[s[15]])
  for i in 0 ..< 8: h[i] = h[i] xor v[i] xor v[i + 8]

template feed(ctx, data, blockLen: untyped) =
  # A full buffer is only compressed once more input arrives, because the last
  # block must be compressed with the finalization flag.
  let n = data.len
  var i = 0
  if n > 0 and ctx.used == blockLen:
    ctx.t += uint64(blockLen)
    compress(ctx.h, ctx.buf, ctx.t, false)
    ctx.used = 0
  if ctx.used > 0:
    while i < n and ctx.used < blockLen:
      ctx.buf[ctx.used] = data[i]
      inc ctx.used
      inc i
    if i < n:
      ctx.t += uint64(blockLen)
      compress(ctx.h, ctx.buf, ctx.t, false)
      ctx.used = 0
  while n - i > blockLen:
    ctx.t += uint64(blockLen)
    compress(ctx.h, data.toOpenArray(i, i + blockLen - 1), ctx.t, false)
    i += blockLen
  while i < n:
    if ctx.used == blockLen:
      ctx.t += uint64(blockLen)
      compress(ctx.h, ctx.buf, ctx.t, false)
      ctx.used = 0
    ctx.buf[ctx.used] = data[i]
    inc ctx.used
    inc i

func initBlake2b*(outLen: int = 64, key: openArray[byte] = []): Blake2b =
  ## Raises `Blake2Error` for a digest length outside 1..64 or a key over 64 bytes.
  if outLen < 1 or outLen > 64:
    raise newException(Blake2Error, "digest length must be 1 to 64 bytes")
  if key.len > 64:
    raise newException(Blake2Error, "key must be at most 64 bytes")
  result.h = Iv64
  result.h[0] = result.h[0] xor 0x01010000'u64 xor (uint64(key.len) shl 8) xor uint64(outLen)
  result.outLen = outLen
  if key.len > 0:
    for x in key:
      result.buf[result.used] = x
      inc result.used
    result.used = 128

func initBlake2s*(outLen: int = 32, key: openArray[byte] = []): Blake2s =
  ## Raises `Blake2Error` for a digest length outside 1..32 or a key over 32 bytes.
  if outLen < 1 or outLen > 32:
    raise newException(Blake2Error, "digest length must be 1 to 32 bytes")
  if key.len > 32:
    raise newException(Blake2Error, "key must be at most 32 bytes")
  result.h = Iv32
  result.h[0] = result.h[0] xor 0x01010000'u32 xor (uint32(key.len) shl 8) xor uint32(outLen)
  result.outLen = outLen
  if key.len > 0:
    for x in key:
      result.buf[result.used] = x
      inc result.used
    result.used = 64

func update*(ctx: var Blake2b, data: openArray[byte]) = feed(ctx, data, 128)
func update*(ctx: var Blake2s, data: openArray[byte]) = feed(ctx, data, 64)

func finish*(ctx: var Blake2b): seq[byte] =
  ## Completes the hash. The context must not be updated afterwards.
  ctx.t += uint64(ctx.used)
  for i in ctx.used ..< 128: ctx.buf[i] = 0
  compress(ctx.h, ctx.buf, ctx.t, true)
  result = newSeq[byte](ctx.outLen)
  for i in 0 ..< ctx.outLen: result[i] = byte(ctx.h[i div 8] shr (8 * (i mod 8)))

func finish*(ctx: var Blake2s): seq[byte] =
  ctx.t += uint64(ctx.used)
  for i in ctx.used ..< 64: ctx.buf[i] = 0
  compress(ctx.h, ctx.buf, ctx.t, true)
  result = newSeq[byte](ctx.outLen)
  for i in 0 ..< ctx.outLen: result[i] = byte(ctx.h[i div 4] shr (8 * (i mod 4)))

func blake2b*(data: openArray[byte], outLen: int = 64, key: openArray[byte] = []): seq[byte] =
  ## BLAKE2b digest; with a non-empty `key` it is a MAC.
  var ctx = initBlake2b(outLen, key)
  ctx.update(data)
  ctx.finish()

func blake2s*(data: openArray[byte], outLen: int = 32, key: openArray[byte] = []): seq[byte] =
  var ctx = initBlake2s(outLen, key)
  ctx.update(data)
  ctx.finish()
