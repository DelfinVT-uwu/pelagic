## Arithmetic modulo 2^255 - 19 shared by X25519 and Ed25519.
##
## An element is ten signed limbs in int64, alternately 26 and 25 bits wide
## (radix 2^25.5). A product takes 100
## multiplications and needs no 128-bit type. Sums and differences are not
## carried; every multiplication accepts limbs up to about 1.65 * 2^26 and
## returns them reduced to 2^25, so one addition or subtraction of reduced
## values may feed a multiplication directly. Nothing branches on a value.

type Gf* = array[10, int64]

const
  Gf0*: Gf = [0'i64, 0, 0, 0, 0, 0, 0, 0, 0, 0]
  Gf1*: Gf = [1'i64, 0, 0, 0, 0, 0, 0, 0, 0, 0]
  limbShift = [0, 26, 51, 77, 102, 128, 153, 179, 204, 230]

func carryReduce(h: var Gf) =
  ## Brings every limb back to |h| <= 2^25 (2^24 for odd limbs), in the order
  ## that keeps the intermediate values within int64.
  template c26(i, j: int) =
    let c = (h[i] + (1'i64 shl 25)) shr 26
    h[j] += c
    h[i] -= c shl 26
  template c25(i, j: int) =
    let c = (h[i] + (1'i64 shl 24)) shr 25
    h[j] += c
    h[i] -= c shl 25
  c26(0, 1); c26(4, 5)
  c25(1, 2); c25(5, 6)
  c26(2, 3); c26(6, 7)
  c25(3, 4); c25(7, 8)
  c26(4, 5); c26(8, 9)
  block:
    let c = (h[9] + (1'i64 shl 24)) shr 25
    h[0] += c * 19
    h[9] -= c shl 25
  c26(0, 1)

func cswap*(p, q: var Gf, bit: int64) =
  let mask = not (bit - 1)
  for i in 0 ..< 10:
    let t = mask and (p[i] xor q[i])
    p[i] = p[i] xor t
    q[i] = q[i] xor t

func add*(a, b: Gf): Gf =
  for i in 0 ..< 10: result[i] = a[i] + b[i]

func sub*(a, b: Gf): Gf =
  for i in 0 ..< 10: result[i] = a[i] - b[i]

import std/[macros, strutils]

const carryCode = """
block:
  var c = (h0 + (1'i64 shl 25)) shr 26
  h1 += c; h0 -= c shl 26
  c = (h4 + (1'i64 shl 25)) shr 26
  h5 += c; h4 -= c shl 26
  c = (h1 + (1'i64 shl 24)) shr 25
  h2 += c; h1 -= c shl 25
  c = (h5 + (1'i64 shl 24)) shr 25
  h6 += c; h5 -= c shl 25
  c = (h2 + (1'i64 shl 25)) shr 26
  h3 += c; h2 -= c shl 26
  c = (h6 + (1'i64 shl 25)) shr 26
  h7 += c; h6 -= c shl 26
  c = (h3 + (1'i64 shl 24)) shr 25
  h4 += c; h3 -= c shl 25
  c = (h7 + (1'i64 shl 24)) shr 25
  h8 += c; h7 -= c shl 25
  c = (h4 + (1'i64 shl 25)) shr 26
  h5 += c; h4 -= c shl 26
  c = (h8 + (1'i64 shl 25)) shr 26
  h9 += c; h8 -= c shl 26
  c = (h9 + (1'i64 shl 24)) shr 25
  h0 += c * 19; h9 -= c shl 25
  c = (h0 + (1'i64 shl 25)) shr 26
  h1 += c; h0 -= c shl 26
"""

proc product(square: bool): string =
  ## Straight-line code for the product (or square) of f and g, with all
  ## limbs in local variables so the compiler keeps them in registers. A
  ## cross term of two odd limbs counts twice (the radix is 2^25.5), and a
  ## term at position 10 or above wraps around with a factor of 19.
  var scaled: seq[string]
  var decls = ""
  proc scaledVar(name: string, i, c: int): string =
    if c == 1: return name & $i
    let v = name & $i & "x" & $c
    if v notin scaled:
      scaled.add v
      decls.add "let " & v & " = " & $c & " * " & name & $i & "\n"
    v
  var sums: array[10, seq[string]]
  for i in 0 ..< 10:
    for j in (if square: i else: 0) ..< 10:
      var cf = 1
      var cg = 1
      if (i and j and 1) == 1: cf *= 2
      if i + j >= 10: cg *= 19
      if square and i != j: cf *= 2
      let g = if square: "f" else: "g"
      sums[(i + j) mod 10].add scaledVar("f", i, cf) & " * " & scaledVar(g, j, cg)
  result = decls
  for k in 0 ..< 10:
    result.add "var h" & $k & " = " & sums[k].join(" + ") & "\n"
  result.add carryCode

macro fieldMul(a, b, res: untyped): untyped =
  var src = ""
  for i in 0 ..< 10:
    src.add "let f" & $i & " = " & a.repr & "[" & $i & "]\n"
    src.add "let g" & $i & " = " & b.repr & "[" & $i & "]\n"
  src.add product(false)
  for i in 0 ..< 10: src.add res.repr & "[" & $i & "] = h" & $i & "\n"
  parseStmt(src)

macro fieldSqr(a, res: untyped): untyped =
  var src = ""
  for i in 0 ..< 10: src.add "let f" & $i & " = " & a.repr & "[" & $i & "]\n"
  src.add product(true)
  for i in 0 ..< 10: src.add res.repr & "[" & $i & "] = h" & $i & "\n"
  parseStmt(src)

func mul*(a, b: Gf): Gf =
  fieldMul(a, b, result)

func sqr*(a: Gf): Gf =
  fieldSqr(a, result)

func mulSmall*(a: Gf, c: int64): Gf =
  ## a * c for a constant c below 2^20.
  for i in 0 ..< 10: result[i] = a[i] * c
  carryReduce(result)

func sqrN(a: Gf, n: int): Gf =
  result = a
  for _ in 0 ..< n: result = sqr(result)

func invert*(z: Gf): Gf =
  ## z^(p-2) with the standard addition chain; the exponent is public.
  let z2 = sqr(z)
  let z9 = mul(sqrN(z2, 2), z)
  let z11 = mul(z9, z2)
  let z5 = mul(sqr(z11), z9)
  let z10 = mul(sqrN(z5, 5), z5)
  let z20 = mul(sqrN(z10, 10), z10)
  let z40 = mul(sqrN(z20, 20), z20)
  let z50 = mul(sqrN(z40, 10), z10)
  let z100 = mul(sqrN(z50, 50), z50)
  let z200 = mul(sqrN(z100, 100), z100)
  let z250 = mul(sqrN(z200, 50), z50)
  mul(sqrN(z250, 5), z11)

func pow2523*(z: Gf): Gf =
  ## z^((p-5)/8), the exponent used to take square roots.
  let z2 = sqr(z)
  let z9 = mul(sqrN(z2, 2), z)
  let z11 = mul(z9, z2)
  let z5 = mul(sqr(z11), z9)
  let z10 = mul(sqrN(z5, 5), z5)
  let z20 = mul(sqrN(z10, 10), z10)
  let z40 = mul(sqrN(z20, 20), z20)
  let z50 = mul(sqrN(z40, 10), z10)
  let z100 = mul(sqrN(z50, 50), z50)
  let z200 = mul(sqrN(z100, 100), z100)
  let z250 = mul(sqrN(z200, 50), z50)
  mul(sqrN(z250, 2), z)

func unpack*(n: openArray[byte]): Gf =
  ## The low 255 bits of a 32-byte little-endian value.
  var padded: array[40, byte]
  for i in 0 ..< 32: padded[i] = n[i]
  for i in 0 ..< 10:
    let pos = limbShift[i]
    var w = 0'u64
    for k in 0 ..< 8: w = w or (uint64(padded[(pos shr 3) + k]) shl (8 * k))
    let width = if (i and 1) == 0: 26 else: 25
    result[i] = int64((w shr (pos and 7)) and ((1'u64 shl width) - 1))

func pack*(n: Gf): array[32, byte] =
  ## The canonical 32-byte encoding, fully reduced.
  var h = n
  var q = (19 * h[9] + (1'i64 shl 24)) shr 25
  for i in 0 ..< 10:
    q = (h[i] + q) shr (if (i and 1) == 0: 26 else: 25)
  h[0] += 19 * q
  for i in 0 ..< 9:
    let w = if (i and 1) == 0: 26 else: 25
    let c = h[i] shr w
    h[i + 1] += c
    h[i] -= c shl w
  h[9] -= (h[9] shr 25) shl 25
  var o: array[40, byte]
  for i in 0 ..< 10:
    let pos = limbShift[i]
    let v = uint64(h[i]) shl (pos and 7)
    for k in 0 ..< 5:
      o[(pos shr 3) + k] = o[(pos shr 3) + k] or byte((v shr (8 * k)) and 0xff)
  for i in 0 ..< 32: result[i] = o[i]

func gf16*(limbs: array[16, int64]): Gf =
  ## A constant given as sixteen 16-bit little-endian limbs.
  var b: array[32, byte]
  for i in 0 ..< 16:
    b[2 * i] = byte(limbs[i] and 0xff)
    b[2 * i + 1] = byte((limbs[i] shr 8) and 0xff)
  unpack(b)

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
