## HQC-1/3/5 against the official known-answer vectors of the HQC team's
## reference implementation (release v5.1.0): key generation, encapsulation and
## decapsulation from the exact randomness each vector used must reproduce the
## public key, secret key, ciphertext and shared secret byte for byte. Also own
## round trips and implicit rejection of altered ciphertexts.
## PELAGIC_HQC_VECTORS can point at a file with more vectors (see
## tests/gen_hqc_vectors.py).
import std/[strutils, random, os]
import ../src/pelagic/[hqc, keccak]

proc unhex(s: string): seq[byte] =
  for i in countup(0, s.len - 2, 2):
    result.add byte(parseHexInt(s[i .. i + 1]))

proc params(n: string): HqcParams =
  case n
  of "HQC-1": Hqc1
  of "HQC-3": Hqc3
  else: Hqc5

var known = 0
for line in lines(getEnv("PELAGIC_HQC_VECTORS", "tests/hqc_vectors.txt")):
  let f = line.split(' ')
  let p = params(f[0])
  let (pk, sk) = keyGenDerand(p, unhex(f[1]))
  doAssert pk == unhex(f[2]), p.name & ": public key differs"
  doAssert sk == unhex(f[3]), p.name & ": secret key differs"
  let (ct, ss) = encapsDerand(p, pk, unhex(f[4]))
  doAssert ct == unhex(f[5]), p.name & ": ciphertext differs"
  doAssert ss == unhex(f[6]), p.name & ": shared secret differs"
  doAssert decaps(p, sk, ct) == ss, p.name & ": decapsulation differs"
  inc known

var rng = initRand(207)
var trips, rejected = 0
for p in [Hqc1, Hqc3, Hqc5]:
  let (pk, sk) = keyGen(p)
  for _ in 0 ..< 3:
    let (ct, ss) = encaps(p, pk)
    doAssert decaps(p, sk, ct) == ss
    inc trips
  let (ct, ss) = encaps(p, pk)
  for region in [0, p.ciphertextBytes div 3, p.ciphertextBytes - 20, p.ciphertextBytes - 1]:
    var bad = ct
    bad[region] = bad[region] xor byte(1 shl rng.rand(7))
    let other = decaps(p, sk, bad)
    doAssert other.len == 32 and other != ss
    doAssert decaps(p, sk, bad) == other, "implicit rejection must be deterministic"
    inc rejected
  doAssertRaises(HqcError): discard encaps(p, pk[0 ..< pk.high])
  doAssertRaises(HqcError): discard decaps(p, sk, newSeq[byte](10))
  doAssertRaises(HqcError): discard decaps(p, sk[0 ..< sk.high], ct)
  doAssertRaises(HqcError): discard keyGenDerand(p, newSeq[byte](31))

echo "OK: ", known, " official known-answer vectors (key generation, encapsulation, decapsulation), ",
     trips, " own round trips, ", rejected, " altered ciphertexts rejected implicitly"
