## The previous field arithmetic (16 limbs of 16 bits), kept
## as an independent reference for tests/tfield25519.nim.

type Gf* = array[16, int64]

const
  Gf0*: Gf = [0'i64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
  Gf1*: Gf = [1'i64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
  A24*: Gf = [0xDB41'i64, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

func carry*(o: var Gf) =
  for i in 0 ..< 16:
    o[i] += 1'i64 shl 16
    let c = ashr(o[i], 16)
    if i < 15:
      o[i + 1] += c - 1
    else:
      o[0] += 38 * (c - 1)
    o[i] -= c shl 16

func cswap*(p, q: var Gf, bit: int64) =
  let mask = not (bit - 1)
  for i in 0 ..< 16:
    let t = mask and (p[i] xor q[i])
    p[i] = p[i] xor t
    q[i] = q[i] xor t

func add*(a, b: Gf): Gf =
  for i in 0 ..< 16: result[i] = a[i] + b[i]

func sub*(a, b: Gf): Gf =
  for i in 0 ..< 16: result[i] = a[i] - b[i]

func mul*(a, b: Gf): Gf =
  var t: array[31, int64]
  for i in 0 ..< 16:
    for j in 0 ..< 16:
      t[i + j] += a[i] * b[j]
  for i in 0 ..< 15:
    t[i] += 38 * t[i + 16]
  for i in 0 ..< 16:
    result[i] = t[i]
  carry(result)
  carry(result)

func sqr*(a: Gf): Gf = mul(a, a)

func invert*(z: Gf): Gf =
  ## z^(p-2) by square-and-multiply; the exponent is public.
  var c = z
  for a in countdown(253, 0):
    c = sqr(c)
    if a != 2 and a != 4:
      c = mul(c, z)
  c

func unpack*(n: openArray[byte]): Gf =
  for i in 0 ..< 16:
    result[i] = int64(n[2 * i]) + (int64(n[2 * i + 1]) shl 8)
  result[15] = result[15] and 0x7fff

func pack*(n: Gf): array[32, byte] =
  var t = n
  carry(t)
  carry(t)
  carry(t)
  for _ in 0 ..< 2:
    var m: Gf
    m[0] = t[0] - 0xffed
    for i in 1 ..< 15:
      m[i] = t[i] - 0xffff - (ashr(m[i - 1], 16) and 1)
      m[i - 1] = m[i - 1] and 0xffff
    m[15] = t[15] - 0x7fff - (ashr(m[14], 16) and 1)
    let b = ashr(m[15], 16) and 1
    m[14] = m[14] and 0xffff
    cswap(t, m, 1 - b)
  for i in 0 ..< 16:
    result[2 * i] = byte(t[i] and 0xff)
    result[2 * i + 1] = byte(ashr(t[i], 8) and 0xff)

func pow2523*(i: Gf): Gf =
  ## i^((p-5)/8), the exponent used to take square roots.
  var c = i
  for a in countdown(250, 0):
    c = sqr(c)
    if a != 1: c = mul(c, i)
  c

func parity*(a: Gf): int =
  ## Least significant bit of the canonical representative.
  int(pack(a)[0] and 1)

func isEqual*(a, b: Gf): bool =
  let x = pack(a)
  let y = pack(b)
  var diff = 0'u8
  for i in 0 ..< 32: diff = diff or (x[i] xor y[i])
  diff == 0

func isCanonical*(b: openArray[byte]): bool =
  ## True if the 255 low bits of `b` encode a value below p.
  var masked: array[32, byte]
  for i in 0 ..< 32: masked[i] = b[i]
  masked[31] = masked[31] and 0x7f
  pack(unpack(b)) == masked
