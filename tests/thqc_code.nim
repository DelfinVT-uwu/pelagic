## Internals of HQC checked on their own: the Reed-Solomon and Reed-Muller
## decoders correct every error pattern up to their guaranteed capacity, and the
## Karatsuba carry-less product equals a schoolbook product and satisfies the
## ring identities of F2[x]/(x^n - 1).
import std/random
include ../src/pelagic/hqc

proc schoolbook(a, b: openArray[uint64]): seq[uint64] =
  let n = a.len
  result = newSeq[uint64](2 * n)
  for i in 0 ..< n:
    for bit in 0 ..< 64:
      if ((a[i] shr uint64(bit)) and 1) == 1:
        for j in 0 ..< n:
          result[i + j] = result[i + j] xor (b[j] shl uint64(bit))
          if bit > 0: result[i + j + 1] = result[i + j + 1] xor (b[j] shr uint64(64 - bit))

proc rotate(p: HqcParams, a: seq[uint64], k: int): seq[uint64] =
  ## a * x^k modulo x^n - 1, bit by bit.
  result = newSeq[uint64](p.vecNWords)
  for i in 0 ..< p.n:
    if ((a[i shr 6] shr uint64(i and 63)) and 1) == 1:
      let j = (i + k) mod p.n
      result[j shr 6] = result[j shr 6] or (1'u64 shl uint64(j and 63))

var rng = initRand(51)

proc randWords(p: HqcParams): seq[uint64] =
  result = newSeq[uint64](p.vecNWords)
  for i in 0 ..< result.len: result[i] = uint64(rng.next())
  result[^1] = result[^1] and ((1'u64 shl uint64(p.n and 63)) - 1)

for p in [Hqc1, Hqc3, Hqc5]:
  # Reed-Muller: the duplicated RM(1,7) code corrects up to 32 * mult - 1 flips
  let mult = p.n2 div 128
  for trial in 0 ..< 60:
    var msg = newSeq[byte](p.n1)
    for i in 0 ..< p.n1: msg[i] = byte(rng.rand(255))
    var cw = rmEncode(p, msg)
    for i in 0 ..< p.n1:
      var flipped: seq[int]
      while flipped.len < 32 * mult - 1:
        let bitPos = rng.rand(mult * 128 - 1)
        if bitPos notin flipped:
          flipped.add bitPos
          let abs = i * mult * 128 + bitPos
          cw[abs shr 3] = cw[abs shr 3] xor byte(1 shl (abs and 7))
    doAssert rmDecode(p, cw) == msg, p.name & ": Reed-Muller failed within capacity"

  # Reed-Solomon: up to t symbol errors anywhere in the codeword
  for trial in 0 ..< 400:
    var msg = newSeq[byte](p.k)
    for i in 0 ..< p.k: msg[i] = byte(rng.rand(255))
    var cw = rsEncode(p, msg)
    let errs = rng.rand(p.t)
    var hit: seq[int]
    while hit.len < errs:
      let pos = rng.rand(p.n1 - 1)
      if pos notin hit:
        hit.add pos
        cw[pos] = cw[pos] xor byte(rng.rand(1 .. 255))
    doAssert rsDecode(p, cw) == msg, p.name & ": Reed-Solomon failed within capacity with " & $errs & " errors"
  # exactly t errors, all inside the message part and all inside the parity part
  for part in 0 .. 1:
    var msg = newSeq[byte](p.k)
    for i in 0 ..< p.k: msg[i] = byte(rng.rand(255))
    var cw = rsEncode(p, msg)
    let lo = if part == 0: p.n1 - p.k else: 0
    let hi = if part == 0: p.n1 - 1 else: p.n1 - p.k - 1
    var hit: seq[int]
    while hit.len < p.t and hit.len <= hi - lo:
      let pos = rng.rand(lo .. hi)
      if pos notin hit:
        hit.add pos
        cw[pos] = cw[pos] xor byte(rng.rand(1 .. 255))
    doAssert rsDecode(p, cw) == msg

  # carry-less product
  for trial in 0 ..< 3:
    let a = randWords(p)
    let b = randWords(p)
    let c = randWords(p)
    doAssert clmul(a, b) == schoolbook(a, b), p.name & ": Karatsuba differs from schoolbook"
    doAssert vectMul(p, a, b) == vectMul(p, b, a)
    doAssert vectMul(p, xorWords(a, b), c) == xorWords(vectMul(p, a, c), vectMul(p, b, c))
    let k = rng.rand(1 .. p.n - 1)
    var xk = newSeq[uint64](p.vecNWords)
    xk[k shr 6] = 1'u64 shl uint64(k and 63)
    doAssert vectMul(p, a, xk) == rotate(p, a, k), p.name & ": multiplication by x^k is not a rotation"
    var one = newSeq[uint64](p.vecNWords)
    one[0] = 1
    doAssert vectMul(p, a, one) == a

# rejection sampling: the threshold is floor(2^24 / n) * n, the acceptance test
# is exact at the boundary, and the Barrett reduction equals the remainder for
# every 24-bit candidate
for p in [Hqc1, Hqc3, Hqc5]:
  doAssert p.threshold == uint32(((1 shl 24) div p.n) * p.n), p.name & ": threshold"
  doAssert rejectionAccepts(p, p.threshold - 1) == 1 and rejectionAccepts(p, p.threshold) == 0
  doAssert rejectionAccepts(p, p.threshold + 1) == 0 and rejectionAccepts(p, 0) == 1
  doAssert rejectionAccepts(p, (1'u32 shl 24) - 1) == 0
  for x in 0'u32 ..< (1'u32 shl 24):
    doAssert barrett(p, x) == x mod uint32(p.n), p.name & ": Barrett reduction differs from the remainder"

# a flagged position whose locator derivative vanishes is not corrected
for p in [Hqc1, Hqc3, Hqc5]:
  let beta = p.evalPow[0][0]
  var sigma = newSeq[uint32](p.t + 1)
  sigma[0] = 1
  sigma[2] = gfInverse(gfMulC(beta, beta))       # sigma(beta) = 0, no odd terms
  var cdw = newSeq[byte](p.n1)
  for i in 0 ..< p.n1: cdw[i] = byte(rng.rand(255))
  var synd = newSeq[uint32](2 * p.t)
  for i in 0 ..< synd.len: synd[i] = uint32(rng.rand(1 .. 255))
  doAssert rsCorrect(p, cdw, synd, sigma) == cdw[p.n1 - p.k ..< p.n1], p.name & ": corrected a position with a zero denominator"

echo "OK: Reed-Muller and Reed-Solomon decode every pattern within capacity; Karatsuba product equals schoolbook and obeys ring identities"
