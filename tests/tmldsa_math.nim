## Mathematical properties behind ML-DSA, checked over the whole domain where
## that is feasible: the NTT as an isomorphism with negacyclic convolution,
## Power2Round, Decompose and the hint round trip (all 8,380,417 residues),
## Montgomery and Barrett-style reduction, bit packing, SampleInBall, and the
## strict hint decoder. Includes the module to reach its private functions.
import std/[random, strutils]
include ../src/pelagic/mldsa

var rng = initRand(204)
const qq = int64(Q)

func modq(x: int64): int64 =
  result = x mod qq
  if result < 0: result += qq

block constants:
  doAssert Zetas[1] == 25847 and Zetas[2] == -2608894 and Zetas[3] == -518909
  doAssert InvNttScale == 41978
  doAssert powMod(Root, 256) == qq - 1, "1753 must have order exactly 512"
  doAssert powMod(Root, 512) == 1
  doAssert ((int64(Q) * int64(QInv)) and 0xffffffff'i64) == 1, "QInv is q^-1 mod 2^32"
  doAssert (int64(Q) - 1) mod 512 == 0

block montgomery:
  let rInv = powMod(MontR, qq - 2)
  for _ in 0 ..< 2_000_000:
    let a = int64(rng.rand(int32.high.int)) - int64(1 shl 30)
    let b = int64(rng.rand(int32.high.int)) - int64(1 shl 30)
    let prod = a * b
    if abs(prod) < int64(Q) * (1'i64 shl 31):
      let r = montReduce(prod)
      doAssert modq(int64(r)) == modq(prod) * rInv mod qq
      doAssert abs(int64(r)) <= qq
  for a in [int32.low, int32.low + 1, -1, 0, 1, Q - 1, Q, 2 * Q, int32.high]:
    let r = reduce32(a)
    doAssert modq(int64(r)) == modq(int64(a))
    doAssert r >= -6283008 and r <= 6283008
  for _ in 0 ..< 2_000_000:
    let a = int32(int64(rng.rand(0xffffffff)) - (1'i64 shl 31))
    let r = reduce32(a)
    doAssert modq(int64(r)) == modq(int64(a)) and abs(int64(r)) <= 6283008

block nttIsConvolution:
  for _ in 0 ..< 40:
    var a, b: Poly
    for i in 0 ..< 256:
      a[i] = int32(rng.rand(Q - 1))
      b[i] = int32(rng.rand(Q - 1))
    var expected: array[256, int64]
    for i in 0 ..< 256:
      for j in 0 ..< 256:
        let term = int64(a[i]) * int64(b[j]) mod qq
        if i + j < 256: expected[i + j] = (expected[i + j] + term) mod qq
        else: expected[i + j - 256] = (expected[i + j - 256] - term + qq) mod qq
    var ah = a
    var bh = b
    ntt(ah)
    ntt(bh)
    var c: Poly
    pointwiseAcc(c, ah, bh)
    for i in 0 ..< 256: c[i] = reduce32(c[i])
    invNtt(c)
    for i in 0 ..< 256:
      doAssert modq(int64(c[i])) == expected[i], "product differs from negacyclic convolution"

block power2RoundExhaustive:
  for a in 0'i32 ..< Q:
    let (a1, a0) = power2Round(a)
    doAssert a == (a1 shl D) + a0
    doAssert a0 > -(1 shl (D - 1)) and a0 <= (1 shl (D - 1))
    doAssert a1 >= 0 and a1 <= 1023

proc decomposeAndHints(gamma2: int) =
  let m = int32((Q - 1) div (2 * int32(gamma2)))
  var zs = @[0, 1, -1, 2, -2, gamma2 - 1, gamma2, -gamma2, -(gamma2 - 1), gamma2 div 2]
  for a in 0'i32 ..< Q:
    let (a1, a0) = decompose(a, gamma2)
    doAssert a0 >= -gamma2 and a0 <= gamma2, "low part out of range"
    doAssert a1 >= 0 and a1 < m, "high part out of range"
    doAssert modq(int64(a1) * 2 * int64(gamma2) + int64(a0)) == int64(a), "decompose does not reconstruct"
    for z in zs:
      let b = int32(modq(int64(a) + int64(z)))
      let hint = highBits(a, gamma2) != highBits(b, gamma2)
      doAssert useHint(hint, a, gamma2) == highBits(b, gamma2), "hint round trip failed"

decomposeAndHints((8380417 - 1) div 88)
decomposeAndHints((8380417 - 1) div 32)

block packing:
  for bits in [3, 4, 6, 10, 13, 18, 20]:
    for _ in 0 ..< 200:
      var v: array[256, int32]
      for i in 0 ..< 256: v[i] = int32(rng.rand((1 shl bits) - 1))
      var buf: seq[byte]
      packBits(buf, v, bits)
      doAssert buf.len == 32 * bits
      let back = unpackBits(buf, bits)
      for i in 0 ..< 256: doAssert back[i] == v[i]

block sampleInBallWeight:
  for prm in [MlDsa44, MlDsa65, MlDsa87]:
    for _ in 0 ..< 200:
      var seed = newSeq[byte](prm.cBytes)
      for i in 0 ..< seed.len: seed[i] = byte(rng.rand(255))
      let c = sampleInBall(prm, seed)
      var weight = 0
      for x in c:
        doAssert x in [-1'i32, 0, 1]
        weight += abs(int(x))
      doAssert weight == prm.tau

block norm:
  var a: Poly
  doAssert not exceeds(a, 1)
  a[17] = 99
  doAssert not exceeds(a, 100) and exceeds(a, 99) and exceeds(a, 50)
  a[17] = -99
  doAssert not exceeds(a, 100) and exceeds(a, 99)
  a[17] = Q - 99
  doAssert not exceeds(a, 100) and exceeds(a, 99), "values are compared as centered residues"

block hintDecoding:
  let p = MlDsa44
  proc encode(h: seq[Poly]): seq[byte] = packHint(p, h)
  var h = newSeq[Poly](p.k)
  h[0][3] = 1
  h[0][200] = 1
  h[2][0] = 1
  let good = encode(h)
  var back: seq[Poly]
  doAssert unpackHint(p, good, back) and back == h
  var bad = good
  swap(bad[0], bad[1])
  doAssert not unpackHint(p, bad, back), "indices must be strictly increasing"
  bad = good
  bad[1] = bad[0]
  doAssert not unpackHint(p, bad, back), "equal indices must be rejected"
  bad = good
  bad[10] = 1
  doAssert not unpackHint(p, bad, back), "unused slot must be zero"
  bad = good
  bad[p.omega + 1] = 1
  doAssert not unpackHint(p, bad, back), "counts must not decrease"
  bad = good
  bad[p.omega + 3] = byte(p.omega + 1)
  doAssert not unpackHint(p, bad, back), "count above omega"
  var overfull = newSeq[byte](p.omega + p.k)
  for i in 0 ..< p.omega: overfull[i] = byte(i)
  for i in 0 ..< p.k: overfull[p.omega + i] = byte(p.omega + 1)
  doAssert not unpackHint(p, overfull, back), "omega + 1 hints with increasing indices must still be rejected"
  doAssert unpackHint(p, newSeq[byte](p.omega + p.k), back)

echo "OK: constants, Montgomery and reduction, NTT = negacyclic convolution, Power2Round, ",
     "Decompose and hint round trip over all ", Q, " residues for both gamma2, packing, SampleInBall, norm, strict hint decoding"
