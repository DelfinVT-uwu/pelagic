## The radix 2^25.5 field against the older 16-bit-limb implementation, which
## uses a different representation and carry scheme. Operands include limbs at
## the largest magnitude the multiplication accepts, where an overflow in the
## 64-bit accumulators would show.
import std/random
import ../src/pelagic/field25519 as nf
import ./field25519_ref as rf

const shifts = [0, 26, 51, 77, 102, 128, 153, 179, 204, 230]

func pow2Ref(s: int): rf.Gf =
  var b: array[32, byte]
  b[s shr 3] = byte(1 shl (s and 7))
  rf.unpack(b)

func smallRef(v: int64): rf.Gf =
  ## A non-negative value below 2^32 as a reference element.
  result[0] = v and 0xffff
  result[1] = (v shr 16) and 0xffff

func toRef(g: nf.Gf): rf.Gf =
  ## The value sum(limb_i * 2^shift_i) mod p, computed with the reference.
  result = rf.Gf0
  for i in 0 ..< 10:
    let mag = smallRef(abs(g[i]))
    let term = rf.mul(mag, pow2Ref(shifts[i]))
    result = if g[i] < 0: rf.sub(result, term) else: rf.add(result, term)
  rf.carry(result)

proc same(a: nf.Gf, b: rf.Gf, what: string) =
  doAssert nf.pack(a) == rf.pack(b), what & ": results differ"

proc randomGf(rng: var Rand, bound: int64): nf.Gf =
  for i in 0 ..< 10:
    let r = rng.rand(int(2 * bound)) - int(bound)
    result[i] = int64(r)

proc extremeGf(rng: var Rand, bound: int64): nf.Gf =
  for i in 0 ..< 10:
    result[i] = if rng.rand(1) == 0: bound else: -bound

var rng = initRand(25519)
var cases = 0
for bound in [1'i64 shl 25, 1'i64 shl 26, (1'i64 shl 27) - 1]:
  for round in 0 ..< 300:
    let a = if round mod 3 == 0: extremeGf(rng, bound) else: randomGf(rng, bound)
    let b = if round mod 3 == 1: extremeGf(rng, bound) else: randomGf(rng, bound)
    let ra = toRef(a)
    let rb = toRef(b)
    same(nf.mul(a, b), rf.mul(ra, rb), "mul")
    same(nf.sqr(a), rf.sqr(ra), "sqr")
    same(nf.add(a, b), rf.add(ra, rb), "add")
    same(nf.sub(a, b), rf.sub(ra, rb), "sub")
    same(nf.mulSmall(a, 121665), rf.mul(ra, smallRef(121665)), "mulSmall")
    inc cases
for round in 0 ..< 40:
  let a = randomGf(rng, 1'i64 shl 25)
  same(nf.invert(a), rf.invert(toRef(a)), "invert")
  same(nf.pow2523(a), rf.pow2523(toRef(a)), "pow2523")
  inc cases

block:
  var edge: seq[array[32, byte]]
  var p: array[32, byte]
  for i in 0 ..< 32: p[i] = 0xff
  p[0] = 0xed
  p[31] = 0x7f
  for delta in -3 .. 3:
    var v = p
    var carry = delta
    for i in 0 ..< 32:
      let t = int(v[i]) + carry
      v[i] = byte(t and 255)
      carry = t shr 8
    edge.add v
  var all = p
  for i in 0 ..< 32: all[i] = 0xff
  edge.add all
  for v in edge:
    let g = nf.unpack(v)
    let packed = nf.pack(g)
    doAssert packed == rf.pack(rf.unpack(v)), "edge encoding"
    doAssert nf.isCanonical(v) == rf.isCanonical(v), "canonical test"
    inc cases
echo "OK: ", cases, " field cases match the 16-bit-limb reference, limbs up to 2^27"
