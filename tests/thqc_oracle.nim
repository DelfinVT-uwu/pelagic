## HQC against the HQC team's reference implementation (release v5.1.0) on
## inputs that the known-answer files do not contain: random and altered
## ciphertexts (the implicit-rejection key), received words beyond the decoding
## capacity of both codes, and arbitrary polynomials. Needs the oracle binaries
## build/hqc_oracle_{1,3,5}; see tests/oracle/build_hqc_oracle.sh. Skipped when
## they are missing.
import std/[osproc, strutils, random, os]
include ../src/pelagic/hqc

proc hex(b: openArray[byte]): string =
  for x in b: result.add x.toHex(2).toLowerAscii

proc unhex(s: string): seq[byte] =
  for i in countup(0, s.len - 2, 2):
    result.add byte(parseHexInt(s[i .. i + 1]))


var present = true
for n in [1, 3, 5]:
  if not fileExists("build/hqc_oracle_" & $n): present = false
if not present:
  echo "SKIPPED: build/hqc_oracle_{1,3,5} not found (tests/oracle/build_hqc_oracle.sh)"
  quit 0

var rng = initRand(1207)
proc rb(n: int): seq[byte] =
  result = newSeq[byte](n)
  for i in 0 ..< n: result[i] = byte(rng.rand(255))

var checks = 0
for (idx, p) in [(1, Hqc1), (3, Hqc3), (5, Hqc5)]:
  for round in 0 ..< 4:
    let seed = rb(32)
    let (pk, sk) = keyGenDerand(p, seed)
    let kg = execCmdEx("build/hqc_oracle_" & $idx & " keygen " & hex(seed)).output.splitLines
    doAssert kg[0] == "pk=" & hex(pk) and kg[1] == "sk=" & hex(sk), p.name & ": key generation differs"
    let rnd = rb(p.k + 16)
    let (ct, ss) = encapsDerand(p, pk, rnd)
    let en = execCmdEx("build/hqc_oracle_" & $idx & " encaps " & hex(pk) & " " & hex(rnd)).output.splitLines
    doAssert en[0] == "ct=" & hex(ct) and en[1] == "ss=" & hex(ss), p.name & ": encapsulation differs"
    inc checks, 2

    # decapsulation of valid, altered and unrelated ciphertexts: the rejection
    # key must agree too
    var cases: seq[seq[byte]] = @[ct]
    for _ in 0 ..< 6:
      var bad = ct
      let nb = rng.rand(1 .. 3)
      for _ in 0 ..< nb:
        bad[rng.rand(bad.high)] = byte(rng.rand(255))
      cases.add bad
    var highBit = ct                      # a set bit above position n in u
    highBit[p.vecNBytes - 1] = highBit[p.vecNBytes - 1] or byte(0x80)
    cases.add highBit
    var saltBad = ct
    saltBad[saltBad.high] = saltBad[saltBad.high] xor 1
    cases.add saltBad
    cases.add rb(p.ciphertextBytes)
    cases.add newSeq[byte](p.ciphertextBytes)
    for c in cases:
      let mine = hex(decaps(p, sk, c))
      let theirs = execCmdEx("build/hqc_oracle_" & $idx & " decaps " & hex(sk) & " " & hex(c)).output.strip
      doAssert theirs == "ss=" & mine, p.name & ": decapsulation differs from the reference"
      inc checks

  # decoders on words with random numbers of errors, far beyond capacity too
  for trial in 0 ..< 30:
    var msg = rb(p.k)
    var cw = rsEncode(p, msg)
    let errs = rng.rand(0 .. p.t * 2)
    for _ in 0 ..< errs: cw[rng.rand(cw.high)] = byte(rng.rand(255))
    let theirs = execCmdEx("build/hqc_oracle_" & $idx & " rs " & hex(cw)).output.strip
    doAssert theirs == "msg=" & hex(rsDecode(p, cw)), p.name & ": Reed-Solomon decoder differs with " & $errs & " errors"
    inc checks
  for _ in 0 ..< 5:
    let cw = rb(p.n1)                                  # random words, not code words
    let theirs = execCmdEx("build/hqc_oracle_" & $idx & " rs " & hex(cw)).output.strip
    doAssert theirs == "msg=" & hex(rsDecode(p, cw)), p.name & ": Reed-Solomon decoder differs on a random word"
    inc checks
  for trial in 0 ..< 30:
    var msg = rb(p.n1)
    var cw = rmEncode(p, msg)
    let flips = rng.rand(0 .. 64 * (p.n2 div 128))
    for _ in 0 ..< flips:
      let blk = rng.rand(p.n1 - 1)
      let bit = blk * p.n2 + rng.rand(p.n2 - 1)
      cw[bit shr 3] = cw[bit shr 3] xor byte(1 shl (bit and 7))
    let theirs = execCmdEx("build/hqc_oracle_" & $idx & " rm " & hex(cw)).output.strip
    doAssert theirs == "msg=" & hex(rmDecode(p, cw)), p.name & ": Reed-Muller decoder differs with " & $flips & " flips"
    inc checks
  for _ in 0 ..< 5:
    let cw = rb(p.vecN1N2Bytes)
    let theirs = execCmdEx("build/hqc_oracle_" & $idx & " rm " & hex(cw)).output.strip
    doAssert theirs == "msg=" & hex(rmDecode(p, cw)), p.name & ": Reed-Muller decoder differs on a random word"
    inc checks
  for _ in 0 ..< 4:
    let a = rb(p.vecNBytes)
    let b = rb(p.vecNBytes)
    let theirs = execCmdEx("build/hqc_oracle_" & $idx & " mul " & hex(a) & " " & hex(b)).output.strip
    doAssert theirs == "prod=" & hex(toBytes(vectMul(p, toWords(a, p.vecNWords), toWords(b, p.vecNWords)), p.vecNBytes)),
      p.name & ": polynomial product differs"
    inc checks

echo "OK: ", checks, " comparisons with the reference implementation (keys, ciphertexts, rejection keys, both decoders beyond capacity, products)"
