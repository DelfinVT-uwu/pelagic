## X25519 key agreement (RFC 7748). The ladder swaps with masks instead of
## branching on key bits.

import ./field25519
import ./wipe
import ./simd

type X25519Error* = object of CatchableError

func x25519*(scalar, point: openArray[byte]): array[32, byte] =
  ## X25519(scalar, u) from RFC 7748. The scalar is clamped as the RFC
  ## specifies and the top bit of `point` is ignored. The result can be all
  ## zero when `point` has small order; use `sharedSecret` to reject that.
  if scalar.len != 32 or point.len != 32:
    raise newException(X25519Error, "scalar and point must be 32 bytes")
  when simdBuild:
    if hasFeatures(0):
      x25519Raw(addr result[0], unsafeAddr scalar[0], unsafeAddr point[0])
      return
  var z: array[32, byte]
  for i in 0 ..< 32: z[i] = scalar[i]
  z[31] = (z[31] and 127) or 64
  z[0] = z[0] and 248
  let x = unpack(point)
  var a = Gf1
  var b = x
  var c = Gf0
  var d = Gf1
  var swap = 0'i64
  for i in countdown(254, 0):
    let r = int64((z[i shr 3] shr (i and 7)) and 1)
    swap = swap xor r
    cswap(a, b, swap)
    cswap(c, d, swap)
    swap = r
    let e = add(a, c)
    a = sub(a, c)
    c = add(b, d)
    b = sub(b, d)
    d = sqr(e)
    let f = sqr(a)
    a = mul(c, a)
    c = mul(b, e)
    let e2 = add(a, c)
    a = sub(a, c)
    b = sqr(a)
    c = sub(d, f)
    a = mulSmall(c, 121665)
    a = add(a, d)
    c = mul(c, a)
    a = mul(d, f)
    d = mul(b, x)
    b = sqr(e2)
  cswap(a, b, swap)
  cswap(c, d, swap)
  result = pack(mul(a, invert(c)))
  wipe(z)
  wipe(a)
  wipe(b)
  wipe(c)
  wipe(d)

func x25519Base*(scalar: openArray[byte]): array[32, byte] =
  ## The public key for `scalar`: X25519 applied to the base point u = 9.
  var base: array[32, byte]
  base[0] = 9
  x25519(scalar, base)

func sharedSecret*(scalar, peerPublic: openArray[byte]): array[32, byte] =
  ## X25519 that raises `X25519Error` when the result is all zero, which
  ## happens only for peer keys of small order (RFC 7748, section 6.1).
  result = x25519(scalar, peerPublic)
  var acc = 0'u8
  for b in result: acc = acc or b
  if acc == 0:
    raise newException(X25519Error, "peer public key has small order")
