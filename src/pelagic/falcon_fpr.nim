## Floating point for Falcon, done with integers. A value is the bit pattern of
## an IEEE 754 binary64 number held in a uint64, and every operation is made of
## shifts, masks and integer arithmetic only, so that the time taken does not
## depend on the operands and the result does not depend on the platform's FPU.
## Results are the correctly rounded (nearest, ties to even) binary64 values;
## subnormals are flushed to zero and infinities and NaNs are not handled, which
## Falcon's value ranges never need. The sign of a zero result can differ from
## IEEE 754 (0 / -1 is +0 here), which Falcon does not depend on.

{.push overflowChecks: off, rangeChecks: off.}

type Fpr* = uint64

const
  zero* = 0'u64
  one* = 4607182418800017408'u64
  two* = 4611686018427387904'u64
  onehalf* = 4602678819172646912'u64
  invsqrt2* = 4604544271217802189'u64
  invsqrt8* = 4600040671590431693'u64
  ptwo31* = 4746794007248502784'u64
  ptwo31m1* = 4746794007244308480'u64
  mtwo31m1* = 13970166044099084288'u64
  ptwo63m1* = 4890909195324358656'u64
  mtwo63m1* = 14114281232179134464'u64
  ptwo63* = 4890909195324358656'u64
  fprQ* = 4667981563525332992'u64
  inverseOfQ* = 4545632735260551042'u64
  inv2SqrSigma0* = 4594603506513722306'u64
  log2* = 4604418534313441775'u64
  invLog2* = 4609176140021203710'u64
  bnormMax* = 4670353323383631276'u64
  invSigma* = [0'u64, 4574611497772390042'u64, 4574501679055810265'u64,
    4574396282908341804'u64, 4574245855758572086'u64, 4574103865040221165'u64,
    4573969550563515544'u64, 4573842244705920822'u64, 4573721358406441454'u64,
    4573606369665796042'u64, 4573496814039276259'u64]
  sigmaMin* = [0'u64, 4607707126469777035'u64, 4607777455861499430'u64,
    4607846828256951418'u64, 4607949175006100261'u64, 4608049571757433526'u64,
    4608148125896792003'u64, 4608244935301382692'u64, 4608340089478362016'u64,
    4608433670533905013'u64, 4608525754002622308'u64]

func neg64(x: uint64): uint64 {.inline.} = 0'u64 - x

func ursh(x: uint64, n: int): uint64 {.inline.} =
  ## Shift right by n in 0 .. 63 using two steps of at most 32, so that it does
  ## not rely on a variable shift count above 31.
  let y = x xor ((x xor (x shr 32)) and neg64(uint64(n shr 5)))
  y shr uint64(n and 31)

func irsh(x: int64, n: int): int64 {.inline.} =
  let y = x xor ((x xor ashr(x, 32)) and (0'i64 - int64(n shr 5)))
  ashr(y, n and 31)

func ulsh(x: uint64, n: int): uint64 {.inline.} =
  let y = x xor ((x xor (x shl 32)) and neg64(uint64(n shr 5)))
  y shl uint64(n and 31)

func norm64(m: var uint64, e: var int) {.inline.} =
  ## Left-shifts m until its top bit is set (0 stays 0) and lowers e by the shift.
  e -= 63
  var nt: uint32
  nt = uint32(m shr 32)
  nt = (nt or (0'u32 - nt)) shr 31
  m = m xor ((m xor (m shl 32)) and (uint64(nt) - 1))
  e += int(nt shl 5)
  nt = uint32(m shr 48)
  nt = (nt or (0'u32 - nt)) shr 31
  m = m xor ((m xor (m shl 16)) and (uint64(nt) - 1))
  e += int(nt shl 4)
  nt = uint32(m shr 56)
  nt = (nt or (0'u32 - nt)) shr 31
  m = m xor ((m xor (m shl 8)) and (uint64(nt) - 1))
  e += int(nt shl 3)
  nt = uint32(m shr 60)
  nt = (nt or (0'u32 - nt)) shr 31
  m = m xor ((m xor (m shl 4)) and (uint64(nt) - 1))
  e += int(nt shl 2)
  nt = uint32(m shr 62)
  nt = (nt or (0'u32 - nt)) shr 31
  m = m xor ((m xor (m shl 2)) and (uint64(nt) - 1))
  e += int(nt shl 1)
  nt = uint32(m shr 63)
  m = m xor ((m xor (m shl 1)) and (uint64(nt) - 1))
  e += int(nt)

func pack(s: int, e0: int, m0: uint64): Fpr =
  ## Builds a value from sign, exponent and a mantissa m in 2^54 .. 2^55-1 (or 0),
  ## rounding to nearest even and flushing results that are too small to zero.
  var e = e0 + 1076
  var m = m0
  var t = uint32(e) shr 31
  m = m and (uint64(t) - 1)
  t = uint32(m shr 54)
  e = e and -int(t)
  result = ((uint64(s) shl 63) or (m shr 2)) + (uint64(uint32(e)) shl 52)
  let f = uint32(m) and 7
  result += uint64((0xC8'u32 shr f) and 1)

func scaled*(i0: int64, sc: int): Fpr =
  ## i * 2^sc. The integer must not be -2^63.
  let s = int(uint64(i0) shr 63)
  var i = i0 xor (0'i64 - int64(s))
  i += int64(s)
  var m = uint64(i)
  var e = 9 + sc
  norm64(m, e)
  m = m or ((uint64(uint32(m) and 0x1FF)) + 0x1FF)
  m = m shr 9
  let t = uint32((uint64(i or (0'i64 - i))) shr 63)
  m = m and neg64(uint64(t))
  e = e and -int(t)
  pack(s, e, m)

func fromInt*(i: int64): Fpr {.inline.} = scaled(i, 0)

func add*(x0, y0: Fpr): Fpr =
  var x = x0
  var y = y0
  var m = (1'u64 shl 63) - 1
  let za = (x and m) - (y and m)
  let cs = uint32(za shr 63) or ((1'u32 - uint32(neg64(za) shr 63)) and uint32(x shr 63))
  m = (x xor y) and neg64(uint64(cs))
  x = x xor m
  y = y xor m

  var ex = int(x shr 52)
  let sx = ex shr 11
  ex = ex and 0x7FF
  m = uint64(uint32((ex + 0x7FF) shr 11)) shl 52
  var xu = ((x and ((1'u64 shl 52) - 1)) or m) shl 3
  ex -= 1078
  var ey = int(y shr 52)
  let sy = ey shr 11
  ey = ey and 0x7FF
  m = uint64(uint32((ey + 0x7FF) shr 11)) shl 52
  var yu = ((y and ((1'u64 shl 52) - 1)) or m) shl 3
  ey -= 1078

  var cc = ex - ey
  yu = yu and neg64(uint64(uint32(cc - 60) shr 31))
  cc = cc and 63
  m = ulsh(1, cc) - 1
  yu = yu or ((yu and m) + m)
  yu = ursh(yu, cc)

  xu = xu + yu - ((yu shl 1) and neg64(uint64(sx xor sy)))
  norm64(xu, ex)
  xu = xu or ((uint64(uint32(xu) and 0x1FF)) + 0x1FF)
  xu = xu shr 9
  ex += 9
  pack(sx, ex, xu)

func sub*(x, y: Fpr): Fpr {.inline.} = add(x, y xor (1'u64 shl 63))

func neg*(x: Fpr): Fpr {.inline.} = x xor (1'u64 shl 63)

func half*(x0: Fpr): Fpr {.inline.} =
  var x = x0 - (1'u64 shl 52)
  let t = ((uint32(x shr 52) and 0x7FF) + 1) shr 11
  x and (uint64(t) - 1)

func double*(x: Fpr): Fpr {.inline.} =
  x + (uint64(((uint32(x shr 52) and 0x7FF'u32) + 0x7FF'u32) shr 11) shl 52)

func mul*(x, y: Fpr): Fpr =
  let xu = (x and ((1'u64 shl 52) - 1)) or (1'u64 shl 52)
  let yu = (y and ((1'u64 shl 52) - 1)) or (1'u64 shl 52)
  let x0 = uint32(xu) and 0x01FFFFFF'u32
  let x1 = uint32(xu shr 25)
  let y0 = uint32(yu) and 0x01FFFFFF'u32
  let y1 = uint32(yu shr 25)
  var w = uint64(x0) * uint64(y0)
  let z0 = uint32(w) and 0x01FFFFFF'u32
  var z1 = uint32(w shr 25)
  w = uint64(x0) * uint64(y1)
  z1 += uint32(w) and 0x01FFFFFF'u32
  var z2 = uint32(w shr 25)
  w = uint64(x1) * uint64(y0)
  z1 += uint32(w) and 0x01FFFFFF'u32
  z2 += uint32(w shr 25)
  var zu = uint64(x1) * uint64(y1)
  z2 += z1 shr 25
  z1 = z1 and 0x01FFFFFF'u32
  zu += uint64(z2)
  zu = zu or (uint64((z0 or z1) + 0x01FFFFFF'u32) shr 25)

  let zv = (zu shr 1) or (zu and 1)
  w = zu shr 55
  zu = zu xor ((zu xor zv) and neg64(w))

  let ex = int((x shr 52) and 0x7FF)
  let ey = int((y shr 52) and 0x7FF)
  let e = ex + ey - 2100 + int(w)
  let s = int((x xor y) shr 63)
  let d = ((ex + 0x7FF) and (ey + 0x7FF)) shr 11
  zu = zu and neg64(uint64(d))
  pack(s, e, zu)

func sqr*(x: Fpr): Fpr {.inline.} = mul(x, x)

func divide*(x, y: Fpr): Fpr =
  ## x / y for y not zero.
  var xu = (x and ((1'u64 shl 52) - 1)) or (1'u64 shl 52)
  let yu = (y and ((1'u64 shl 52) - 1)) or (1'u64 shl 52)
  var qq = 0'u64
  for _ in 0 ..< 55:
    let b = ((xu - yu) shr 63) - 1
    xu -= b and yu
    qq = qq or (b and 1)
    xu = xu shl 1
    qq = qq shl 1
  qq = qq or ((xu or neg64(xu)) shr 63)
  let q2 = (qq shr 1) or (qq and 1)
  let w = qq shr 55
  qq = qq xor ((qq xor q2) and neg64(w))
  let ex = int((x shr 52) and 0x7FF)
  let ey = int((y shr 52) and 0x7FF)
  var e = ex - ey - 55 + int(w)
  var s = int((x xor y) shr 63)
  let d = (ex + 0x7FF) shr 11
  s = s and d
  e = e and -d
  qq = qq and neg64(uint64(d))
  pack(s, e, qq)

func inv*(x: Fpr): Fpr {.inline.} = divide(one, x)

func sqrt*(x: Fpr): Fpr =
  ## Square root of a non-negative value.
  var xu = (x and ((1'u64 shl 52) - 1)) or (1'u64 shl 52)
  let ex = int((x shr 52) and 0x7FF)
  var e = ex - 1023
  xu += xu and neg64(uint64(e and 1))
  e = ashr(e, 1)
  xu = xu shl 1
  var qq = 0'u64
  var s = 0'u64
  var r = 1'u64 shl 53
  for _ in 0 ..< 54:
    let t = s + r
    let b = ((xu - t) shr 63) - 1
    s += (r shl 1) and b
    xu -= t and b
    qq += r and b
    xu = xu shl 1
    r = r shr 1
  qq = qq shl 1
  qq = qq or ((xu or neg64(xu)) shr 63)
  e -= 54
  qq = qq and neg64(uint64(uint32((ex + 0x7FF) shr 11)))
  pack(0, e, qq)

func rint*(x: Fpr): int64 =
  ## Nearest integer, ties to even, for values within +-(2^63-1).
  var m = ((x shl 10) or (1'u64 shl 62)) and ((1'u64 shl 63) - 1)
  var e = 1085 - (int(x shr 52) and 0x7FF)
  m = m and neg64(uint64(uint32(e - 64) shr 31))
  e = e and 63
  let d = ulsh(m, 63 - e)
  let dd = uint32(d) or (uint32(d shr 32) and 0x1FFFFFFF'u32)
  let f = uint32(d shr 61) or ((dd or (0'u32 - dd)) shr 31)
  m = ursh(m, e) + uint64((0xC8'u32 shr f) and 1)
  let s = uint32(x shr 63)
  (cast[int64](m) xor (0'i64 - int64(s))) + int64(s)

func floor*(x: Fpr): int64 =
  let e = int(x shr 52) and 0x7FF
  let t = x shr 63
  var xi = cast[int64](((x shl 10) or (1'u64 shl 62)) and ((1'u64 shl 63) - 1))
  xi = (xi xor (0'i64 - int64(t))) + int64(t)
  let cc = 1085 - e
  xi = irsh(xi, cc and 63)
  xi = xi xor ((xi xor (0'i64 - int64(t))) and (0'i64 - int64(uint32(63 - cc) shr 31)))
  xi

func trunc*(x: Fpr): int64 =
  let e = int(x shr 52) and 0x7FF
  var xu = ((x shl 10) or (1'u64 shl 62)) and ((1'u64 shl 63) - 1)
  let cc = 1085 - e
  xu = ursh(xu, cc and 63)
  xu = xu and neg64(uint64(uint32(cc - 64) shr 31))
  let t = x shr 63
  cast[int64]((xu xor neg64(t)) + t)

func lt*(x, y: Fpr): bool =
  let sx = cast[int64](x)
  var sy = cast[int64](y)
  sy = sy and not ashr(sx xor sy, 63)
  let cc0 = int(ashr(sx - sy, 63)) and 1
  let cc1 = int(ashr(sy - sx, 63)) and 1
  (cc0 xor ((cc0 xor cc1) and int((x and y) shr 63))) == 1

func expmP63*(x, ccs: Fpr): uint64 =
  ## ccs * exp(-x) scaled by 2^63, for 0 <= x < log 2 and 0 <= ccs <= 1, with an
  ## error below 2^-50 relative (polynomial from the FACCT paper,
  ## https://eprint.iacr.org/2018/1234).
  const c = [0x00000004741183A3'u64, 0x00000036548CFC06'u64, 0x0000024FDCBF140A'u64,
    0x0000171D939DE045'u64, 0x0000D00CF58F6F84'u64, 0x000680681CF796E3'u64,
    0x002D82D8305B0FEA'u64, 0x011111110E066FD0'u64, 0x0555555555070F00'u64,
    0x155555555581FF00'u64, 0x400000000002B400'u64, 0x7FFFFFFFFFFF4800'u64,
    0x8000000000000000'u64]
  func mulHigh(z, y: uint64): uint64 =
    let z0 = uint64(uint32(z))
    let z1 = z shr 32
    let y0 = uint64(uint32(y))
    let y1 = y shr 32
    let a = z0 * y1 + ((z0 * y0) shr 32)
    let b = z1 * y0
    result = (a shr 32) + (b shr 32)
    result += (uint64(uint32(a)) + uint64(uint32(b))) shr 32
    result += z1 * y1
  var y = c[0]
  let z = uint64(trunc(mul(x, ptwo63))) shl 1
  for u in 1 ..< c.len:
    y = c[u] - mulHigh(z, y)
  mulHigh(uint64(trunc(mul(ccs, ptwo63))) shl 1, y)

{.pop.}
