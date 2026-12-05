## Ed25519 signatures (RFC 8032, pure Ed25519, no context). Deterministic.
##
## Points are in extended coordinates with the unified addition formula, so
## the scalar multiplication has the same sequence of operations for every
## scalar and swaps with masks. Verification is public-data only.
##
## Verification rejects a signature whose S is not below the group order L, so
## signatures are not malleable, and rejects public keys that are not a
## canonical encoding of a curve point. It does not reject small-order public
## keys (the RFC 8032 equation is checked as written), like OpenSSL.

import ./[field25519, sha2, wipe, simd]

type
  Ed25519Error* = object of CatchableError
  Point = array[4, Gf]

const
  # d = -121665/121666, 2d, the base point (x, y = 4/5, x even) and sqrt(-1) = 2^((p-1)/4),
  # computed from their definitions as 16-bit little-endian limbs.
  Gd = gf16([0x78a3'i64, 0x1359'i64, 0x4dca'i64, 0x75eb'i64, 0xd8ab'i64, 0x4141'i64, 0x0a4d'i64, 0x0070'i64, 0xe898'i64, 0x7779'i64, 0x4079'i64, 0x8cc7'i64, 0xfe73'i64, 0x2b6f'i64, 0x6cee'i64, 0x5203'i64])
  Gd2 = gf16([0xf159'i64, 0x26b2'i64, 0x9b94'i64, 0xebd6'i64, 0xb156'i64, 0x8283'i64, 0x149a'i64, 0x00e0'i64, 0xd130'i64, 0xeef3'i64, 0x80f2'i64, 0x198e'i64, 0xfce7'i64, 0x56df'i64, 0xd9dc'i64, 0x2406'i64])
  Gx = gf16([0xd51a'i64, 0x8f25'i64, 0x2d60'i64, 0xc956'i64, 0xa7b2'i64, 0x9525'i64, 0xc760'i64, 0x692c'i64, 0xdc5c'i64, 0xfdd6'i64, 0xe231'i64, 0xc0a4'i64, 0x53fe'i64, 0xcd6e'i64, 0x36d3'i64, 0x2169'i64])
  Gy = gf16([0x6658'i64, 0x6666'i64, 0x6666'i64, 0x6666'i64, 0x6666'i64, 0x6666'i64, 0x6666'i64, 0x6666'i64, 0x6666'i64, 0x6666'i64, 0x6666'i64, 0x6666'i64, 0x6666'i64, 0x6666'i64, 0x6666'i64, 0x6666'i64])
  Gi = gf16([0xa0b0'i64, 0x4a0e'i64, 0x1b27'i64, 0xc4ee'i64, 0xe478'i64, 0xad2f'i64, 0x1806'i64, 0x2f43'i64, 0xd7a7'i64, 0x3dfb'i64, 0x0099'i64, 0x2b4d'i64, 0xdf0b'i64, 0x4fc1'i64, 0x2480'i64, 0x2b83'i64])
  OrderL = [0xed'i64, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7,
            0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10]

type
  Cached = object
    ypx, ymx, z, t2d: Gf   ## Y+X, Y-X, Z and 2dT of a point

const
  identity: Point = [Gf0, Gf1, Gf1, Gf0]
  identityCached = Cached(ypx: Gf1, ymx: Gf1, z: Gf1, t2d: Gf0)

func toCached(p: Point): Cached =
  Cached(ypx: add(p[1], p[0]), ymx: sub(p[1], p[0]), z: p[2], t2d: mul(p[3], Gd2))

func addCached(p: Point, q: Cached, negate: static bool): Point =
  ## Unified addition (extended twisted Edwards, a = -1); also doubles.
  let a = mul(sub(p[1], p[0]), if negate: q.ypx else: q.ymx)
  let b = mul(add(p[1], p[0]), if negate: q.ymx else: q.ypx)
  let c = mul(p[3], q.t2d)
  let zz = mul(p[2], q.z)
  let d = add(zz, zz)
  let e = sub(b, a)
  let f = if negate: add(d, c) else: sub(d, c)
  let g = if negate: sub(d, c) else: add(d, c)
  let h = add(b, a)
  [mul(e, f), mul(h, g), mul(g, f), mul(e, h)]

func double(p: Point): Point =
  let a = sqr(p[0])
  let b = sqr(p[1])
  let c = sqr(p[2])
  let c2 = add(c, c)
  let e = sub(sub(sqr(add(p[0], p[1])), a), b)
  let g = sub(b, a)
  let f = sub(g, c2)
  let h = sub(Gf0, add(a, b))
  [mul(e, f), mul(g, h), mul(f, g), mul(e, h)]

func cmov(r: var Gf, a: Gf, flag: int64) =
  let mask = 0'i64 - flag
  for i in 0 ..< 10: r[i] = r[i] xor (mask and (r[i] xor a[i]))

func cmov(r: var Cached, a: Cached, flag: int64) =
  cmov(r.ypx, a.ypx, flag)
  cmov(r.ymx, a.ymx, flag)
  cmov(r.z, a.z, flag)
  cmov(r.t2d, a.t2d, flag)

func buildBaseTable(): array[32, array[8, Cached]] =
  ## Entry [i][j] is (j + 1) * 256^i times the base point.
  var base: Point = [Gx, Gy, Gf1, mul(Gx, Gy)]
  for i in 0 ..< 32:
    var acc = base
    for j in 0 ..< 8:
      result[i][j] = toCached(acc)
      acc = addCached(acc, toCached(base), false)
    for _ in 0 ..< 8: base = double(base)

const baseTable = buildBaseTable()

func selectBase(pos: int, digit: int64): Cached =
  ## The multiple `digit` (-8..8) of 256^pos times the base point, read from
  ## every table entry so the access pattern does not depend on the digit.
  let neg = (digit shr 63) and 1
  let mag = digit - (((0'i64 - neg) and digit) shl 1)
  result = identityCached
  for j in 1 .. 8:
    let x = mag xor int64(j)
    cmov(result, baseTable[pos][j - 1], ((x - 1) shr 63) and 1)
  let t = result
  cswap(result.ypx, result.ymx, neg)
  cmov(result.t2d, sub(Gf0, t.t2d), neg)

func baseMult(a: openArray[byte]): Point =
  ## a * B for a 32-byte little-endian scalar below 2^255.
  var e: array[64, int64]
  for i in 0 ..< 32:
    e[2 * i] = int64(a[i] and 15)
    e[2 * i + 1] = int64(a[i] shr 4)
  var carry = 0'i64
  for i in 0 ..< 63:
    e[i] += carry
    carry = (e[i] + 8) shr 4
    e[i] -= carry shl 4
  e[63] += carry
  result = identity
  for i in countup(1, 63, 2):
    result = addCached(result, selectBase(i div 2, e[i]), false)
  for _ in 0 ..< 4: result = double(result)
  for i in countup(0, 62, 2):
    result = addCached(result, selectBase(i div 2, e[i]), false)

func slide(a: openArray[byte]): array[256, int8] =
  ## Signed digits, odd and below 16 in magnitude, with a sum of digit * 2^i
  ## equal to the scalar. Variable time: only for public scalars.
  for i in 0 ..< 256: result[i] = int8((a[i shr 3] shr (i and 7)) and 1)
  for i in 0 ..< 256:
    if result[i] == 0: continue
    var b = 1
    while b <= 6 and i + b < 256:
      if result[i + b] != 0:
        let v = int(result[i + b]) shl b
        if int(result[i]) + v <= 15:
          result[i] = int8(int(result[i]) + v)
          result[i + b] = 0
        elif int(result[i]) - v >= -15:
          result[i] = int8(int(result[i]) - v)
          for k in i + b ..< 256:
            if result[k] == 0:
              result[k] = 1
              break
            result[k] = 0
        else:
          break
      inc b

func buildOddBase(): array[8, Cached] =
  ## 1, 3, ..., 15 times the base point.
  let b: Point = [Gx, Gy, Gf1, mul(Gx, Gy)]
  let b2 = toCached(double(b))
  var acc = b
  for i in 0 ..< 8:
    result[i] = toCached(acc)
    acc = addCached(acc, b2, false)

const oddBase = buildOddBase()

func doubleScalarMult(a: openArray[byte], negA: Point, b: openArray[byte]): Point =
  ## a * negA + b * B for public scalars.
  let ra = slide(a)
  let rb = slide(b)
  var oddA: array[8, Cached]
  let a2 = toCached(double(negA))
  var acc = negA
  for i in 0 ..< 8:
    oddA[i] = toCached(acc)
    acc = addCached(acc, a2, false)
  var top = 255
  while top >= 0 and ra[top] == 0 and rb[top] == 0: dec top
  result = identity
  for i in countdown(top, 0):
    result = double(result)
    if ra[i] > 0: result = addCached(result, oddA[ra[i] div 2], false)
    elif ra[i] < 0: result = addCached(result, oddA[(-ra[i]) div 2], true)
    if rb[i] > 0: result = addCached(result, oddBase[rb[i] div 2], false)
    elif rb[i] < 0: result = addCached(result, oddBase[(-rb[i]) div 2], true)

func encode(p: Point): array[32, byte] =
  let zinv = invert(p[2])
  let x = mul(p[0], zinv)
  result = pack(mul(p[1], zinv))
  result[31] = result[31] xor byte(parity(x) shl 7)

func encodedBaseMult(a: openArray[byte]): array[32, byte] =
  when simdBuild:
    if hasFeatures(0):
      edBaseMultRaw(addr result[0], unsafeAddr a[0])
      return
  encode(baseMult(a))

func decodeNegated(b: openArray[byte], r: var Point): bool =
  ## Decodes a public key into -A (the form verification needs). False if the
  ## encoding is not canonical or is not on the curve.
  if not isCanonical(b): return false
  r[2] = Gf1
  r[1] = unpack(b)
  let num0 = sqr(r[1])
  let den0 = add(mul(num0, Gd), r[2])
  let num = sub(num0, r[2])
  let den2 = sqr(den0)
  let den4 = sqr(den2)
  let den6 = mul(den4, den2)
  var t = mul(mul(den6, num), den0)
  t = pow2523(t)
  t = mul(mul(mul(t, num), den0), den0)
  r[0] = mul(t, den0)
  if not isEqual(mul(sqr(r[0]), den0), num):
    r[0] = mul(r[0], Gi)
  if not isEqual(mul(sqr(r[0]), den0), num): return false
  let sign = int(b[31] shr 7)
  if isEqual(r[0], Gf0) and sign == 1: return false
  if parity(r[0]) == sign: r[0] = sub(Gf0, r[0])
  r[3] = mul(r[0], r[1])
  true

func reduceModL(x: var array[64, int64]): array[32, byte] =
  ## Reduces a 512-bit little-endian value (one byte per limb) modulo L.
  for i in countdown(63, 32):
    var carry = 0'i64
    var j = i - 32
    while j < i - 12:
      x[j] += carry - 16 * x[i] * OrderL[j - (i - 32)]
      carry = ashr(x[j] + 128, 8)
      x[j] -= carry shl 8
      inc j
    x[j] += carry
    x[i] = 0
  var carry = 0'i64
  for j in 0 ..< 32:
    x[j] += carry - ashr(x[31], 4) * OrderL[j]
    carry = ashr(x[j], 8)
    x[j] = x[j] and 255
  for j in 0 ..< 32: x[j] -= carry * OrderL[j]
  for i in 0 ..< 32:
    x[i + 1] += ashr(x[i], 8)
    result[i] = byte(x[i] and 255)

func reduceHash(h: array[64, byte]): array[32, byte] =
  var x: array[64, int64]
  for i in 0 ..< 64: x[i] = int64(h[i])
  reduceModL(x)

func lessThanL(s: openArray[byte]): bool =
  ## Constant time: true if the 256-bit little-endian value s is below L.
  var borrow = 0'i32
  for i in 0 ..< 32:
    borrow = ashr(int32(s[i]) - int32(OrderL[i]) + borrow, 8)
  borrow < 0

func expand(seed: openArray[byte]): tuple[a: array[32, byte], prefix: array[32, byte]] =
  var h = sha512(seed)
  for i in 0 ..< 32:
    result.a[i] = h[i]
    result.prefix[i] = h[32 + i]
  result.a[0] = result.a[0] and 248
  result.a[31] = (result.a[31] and 127) or 64
  wipe(h)

func publicKey*(seed: openArray[byte]): array[32, byte] =
  ## The 32-byte public key for a 32-byte secret seed.
  if seed.len != 32:
    raise newException(Ed25519Error, "seed must be 32 bytes")
  var e = expand(seed)
  result = encodedBaseMult(e.a)
  wipe(e.a)
  wipe(e.prefix)

func sign*(seed, message: openArray[byte]): array[64, byte] =
  ## Signature of `message` under the key derived from the 32-byte `seed`.
  ## The public key is recomputed here rather than taken as an argument, so a
  ## mismatched key cannot leak the secret scalar.
  if seed.len != 32:
    raise newException(Ed25519Error, "seed must be 32 bytes")
  var (a, prefix) = expand(seed)
  let pk = encodedBaseMult(a)
  var hr = initSha512()
  hr.update(prefix)
  hr.update(message)
  var r = reduceHash(hr.finish())
  let rPoint = encodedBaseMult(r)
  var hk = initSha512()
  hk.update(rPoint)
  hk.update(pk)
  hk.update(message)
  let k = reduceHash(hk.finish())
  var x: array[64, int64]
  for i in 0 ..< 32: x[i] = int64(r[i])
  for i in 0 ..< 32:
    for j in 0 ..< 32:
      x[i + j] += int64(k[i]) * int64(a[j])
  let s = reduceModL(x)
  for i in 0 ..< 32:
    result[i] = rPoint[i]
    result[32 + i] = s[i]
  wipe(a)
  wipe(prefix)
  wipe(r)
  wipe(x)

func verify*(publicKey, message, signature: openArray[byte]): bool =
  ## False for any invalid input, including wrong lengths.
  if publicKey.len != 32 or signature.len != 64: return false
  let s = @(signature.toOpenArray(32, 63))
  if not lessThanL(s): return false
  when simdBuild:
    if hasFeatures(0):
      var hk = initSha512()
      hk.update(signature.toOpenArray(0, 31))
      hk.update(publicKey)
      hk.update(message)
      let k = reduceHash(hk.finish())
      var enc: array[32, byte]
      if edVerifyPointRaw(addr enc[0], unsafeAddr publicKey[0], unsafeAddr k[0], unsafeAddr s[0]) == 0:
        return false
      var diff = 0'u8
      for i in 0 ..< 32: diff = diff or (enc[i] xor signature[i])
      return diff == 0
  var negA: Point
  if not decodeNegated(publicKey, negA): return false
  var hk = initSha512()
  hk.update(signature.toOpenArray(0, 31))
  hk.update(publicKey)
  hk.update(message)
  let k = reduceHash(hk.finish())
  let enc = encode(doubleScalarMult(k, negA, s))
  var diff = 0'u8
  for i in 0 ..< 32: diff = diff or (enc[i] xor signature[i])
  diff == 0
