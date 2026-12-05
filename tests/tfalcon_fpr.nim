## Falcon's integer floating point against the processor's IEEE 754 binary64
## arithmetic: every operation must return the identical bit pattern, over wide
## exponent ranges, with zeros, exact ties and heavy cancellation.
import std/[random, math, osproc, strutils, os]
import ../src/pelagic/falcon_fpr

func bits(f: float64): uint64 = cast[uint64](f)
func flt(x: uint64): float64 = cast[float64](x)
func pow2(e: int): float64 = cast[float64](uint64(e + 1023) shl 52)   # exact, normal range only

var rng = initRand(88)
proc rnd(range: int): float64 =
  ## Random normal number with a binary exponent within +-range and random sign.
  let m = 1.0 + float64(rng.next() shr 12) / 4503599627370496.0
  let e = rng.rand(-range .. range)
  result = m * pow2(e)
  if rng.rand(1) == 1: result = -result

proc check(name: string, got, want: uint64, a, b: float64) =
  # the reference does not keep the sign of a zero result in every operation
  if got != want and not (flt(got) == 0.0 and flt(want) == 0.0):
    quit name & ": " & $a & ", " & $b & ": got " & $flt(got) & " want " & $flt(want)

var cases = 0
for round in 0 ..< 300000:
  let r = [3, 60, 300][round mod 3]
  var a = rnd(r)
  var b = rnd(r)
  case rng.rand(6)
  of 0: b = a                         # equal operands: exact cancellation or doubling
  of 1: b = -a
  of 2: b = a * (1.0 + float64(rng.rand(3)) * 1.1102230246251565e-16)   # nearly equal
  of 3: a = float64(rng.rand(-50 .. 50)); b = float64(rng.rand(-50 .. 50)) + 0.5
  of 4, 5:
    # sparse mantissas at any alignment: the rounding and sticky bits then hold
    # patterns such as a lone low bit or an exact tie plus one bit
    proc sparse(e: int): float64 =
      let i = rng.rand(1 .. 52)
      let j = rng.rand(1 .. 52)
      let m = 1.0 + pow2(-i) + (if rng.rand(1) == 1: pow2(-j) else: 0.0)
      result = m * pow2(e)
      if rng.rand(1) == 1: result = -result
    let e = rng.rand(-r .. r)
    a = sparse(e)
    b = sparse(e - rng.rand(0 .. 64))
  else: discard
  check "add", add(bits(a), bits(b)), bits(a + b), a, b
  check "sub", sub(bits(a), bits(b)), bits(a - b), a, b
  check "mul", mul(bits(a), bits(b)), bits(a * b), a, b
  if b != 0.0: check "div", divide(bits(a), bits(b)), bits(a / b), a, b
  check "sqrt", sqrt(bits(abs(a))), bits(sqrt(abs(a))), a, 0
  check "half", half(bits(a)), bits(a / 2.0), a, 0
  check "double", double(bits(a)), bits(a * 2.0), a, 0
  check "neg", neg(bits(a)), bits(-a), a, 0
  doAssert lt(bits(a), bits(b)) == (a < b), "lt " & $a & " " & $b
  inc cases

# zeros
for (a, b) in [(0.0, 0.0), (0.0, 3.5), (-2.5, 0.0), (0.0, -1.0)]:
  check "add0", add(bits(a), bits(b)), bits(a + b), a, b
  check "mul0", mul(bits(a), bits(b)), bits(a * b), a, b
  check "div0", divide(bits(a), bits(if b == 0.0: 1.0 else: b)), bits(a / (if b == 0.0: 1.0 else: b)), a, b
check "sqrt0", sqrt(0), bits(0.0), 0, 0
doAssert lt(bits(-1.0), bits(0.0)) and not lt(bits(0.0), bits(-1.0)) and not lt(bits(1.0), bits(1.0))

# integers
func nearestEven(x: float64): int64 =
  let f = floor(x)
  let d = x - f
  if d < 0.5: int64(f) elif d > 0.5: int64(f) + 1 else: (if int64(f) mod 2 == 0: int64(f) else: int64(f) + 1)
for i in 0 ..< 200000:
  let v = case i mod 4
    of 0: rnd(8) * 0.5
    of 1: float64(rng.rand(-1000 .. 1000)) / 2.0      # exact ties
    of 2: float64(rng.next() shr 2) * (if rng.rand(1) == 1: -1.0 else: 1.0)
    else: rnd(40) * 1e-3
  if abs(v) >= 4.0e18: continue
  doAssert rint(bits(v)) == nearestEven(v), "rint " & $v
  doAssert floor(bits(v)) == int64(floor(v)), "floor " & $v
  doAssert trunc(bits(v)) == int64(trunc(v)), "trunc " & $v
  let n = int64(rng.next() shr 2) * (if rng.rand(1) == 1: -1 else: 1)
  doAssert flt(fromInt(n)) == float64(n), "of " & $n
  let sc = rng.rand(-60 .. 60)
  
  doAssert scaled(n, sc) == bits(float64(n) * pow2(sc)), "scaled " & $n & " " & $sc
doAssert fromInt(0) == 0 and rint(0) == 0 and floor(0) == 0 and trunc(0) == 0

# constants
doAssert flt(one) == 1.0 and flt(two) == 2.0 and flt(onehalf) == 0.5
doAssert flt(fprQ) == 12289.0 and flt(inverseOfQ) == 1.0 / 12289.0
doAssert flt(invsqrt2) == sqrt(0.5) and flt(invsqrt8) == sqrt(0.125)
doAssert flt(ptwo63) == 9223372036854775808.0 and flt(ptwo31) == 2147483648.0
doAssert flt(log2) == ln(2.0), "ln 2"
# the exponential used by the Gaussian sampler, and the sigma tables
for i in 1 .. 10:
  doAssert flt(invSigma[i]) > 1.0 / 200.0 and flt(invSigma[i]) < 1.0 / 100.0, "invSigma " & $i
  doAssert flt(sigmaMin[i]) > 1.1 and flt(sigmaMin[i]) < 1.4, "sigmaMin " & $i
  if i > 1:
    doAssert flt(invSigma[i]) < flt(invSigma[i - 1]) and flt(sigmaMin[i]) > flt(sigmaMin[i - 1]), "tables not monotone"
if fileExists("build/falcon_oracle_9"):
  var checked = 0
  for _ in 0 ..< 3000:
    let x = bits(float64(rng.next() shr 11) / 9007199254740992.0 * 0.6931471805599453)
    let c = bits(float64(rng.next() shr 11) / 9007199254740992.0)
    let theirs = execCmdEx("build/falcon_oracle_9 expm " & x.toHex(16) & " " & c.toHex(16)).output.strip
    doAssert expmP63(x, c).toHex(16).toLowerAscii == theirs.toLowerAscii, "expmP63 " & $flt(x)
    inc checked
  echo "expmP63 identical to the reference on ", checked, " inputs"
else:
  echo "expmP63 not compared: build/falcon_oracle_9 missing"
echo "OK: ", cases, " random operand pairs and 200000 conversions identical to binary64 arithmetic"
