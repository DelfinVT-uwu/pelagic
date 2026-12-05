## ML-DSA against the official NIST ACVP vectors for FIPS 204: key generation
## from seed, signature generation (deterministic and hedged with the given
## randomness; external, internal and external-mu interfaces) and
## verification, including the invalid signatures in the verification set.
import std/[json, strutils]
import ../src/pelagic/mldsa

proc unhex(s: string): seq[byte] =
  for i in countup(0, s.len - 2, 2):
    result.add byte(parseHexInt(s[i .. i + 1]))

proc hex(b: openArray[byte]): string =
  for x in b: result.add x.toHex(2).toUpperAscii

proc params(name: string): MlDsaParams =
  case name
  of "ML-DSA-44": MlDsa44
  of "ML-DSA-65": MlDsa65
  of "ML-DSA-87": MlDsa87
  else: raise newException(ValueError, name)

proc preHashOf(name: string): PreHash =
  case name
  of "SHA2-224": phSha224
  of "SHA2-256": phSha256
  of "SHA2-384": phSha384
  of "SHA2-512": phSha512
  of "SHA2-512/224": phSha512_224
  of "SHA2-512/256": phSha512_256
  of "SHA3-224": phSha3_224
  of "SHA3-256": phSha3_256
  of "SHA3-384": phSha3_384
  of "SHA3-512": phSha3_512
  of "SHAKE-128": phShake128
  of "SHAKE-256": phShake256
  else: raise newException(ValueError, name)

proc load(path: string): JsonNode = parseJson(readFile("tests/vectors/acvp/" & path))

proc expectedByGroup(e: JsonNode): seq[seq[JsonNode]] =
  for g in e["testGroups"]:
    var tests: seq[JsonNode]
    for t in g["tests"]: tests.add t
    result.add tests

var keyGens, signs, verifies, rejects = 0

block keyGen:
  let p = load("mldsa-keyGen-FIPS204.prompt.json")
  let e = load("mldsa-keyGen-FIPS204.expectedResults.json")
  for gi, g in p["testGroups"].getElems:
    let prm = params(g["parameterSet"].getStr)
    for ti, t in g["tests"].getElems:
      let want = e["testGroups"][gi]["tests"][ti]
      doAssert want["tcId"].getInt == t["tcId"].getInt
      let (pk, sk) = keyGenDerand(prm, unhex(t["seed"].getStr))
      doAssert hex(pk) == want["pk"].getStr, "pk mismatch tc " & $t["tcId"]
      doAssert hex(sk) == want["sk"].getStr, "sk mismatch tc " & $t["tcId"]
      inc keyGens

block sigGen:
  let p = load("mldsa-sigGen-FIPS204.prompt.json")
  let e = load("mldsa-sigGen-FIPS204.expectedResults.json")
  for gi, g in p["testGroups"].getElems:
    let prm = params(g["parameterSet"].getStr)
    let deterministic = g["deterministic"].getBool
    let external = g["signatureInterface"].getStr == "external"
    let preHash = external and g["preHash"].getStr == "preHash"
    let externalMu = not external and g["externalMu"].getBool
    for ti, t in g["tests"].getElems:
      let want = e["testGroups"][gi]["tests"][ti]
      doAssert want["tcId"].getInt == t["tcId"].getInt
      let sk = unhex(t["sk"].getStr)
      let rnd = if deterministic: newSeq[byte](32) else: unhex(t["rnd"].getStr)
      let sig =
        if preHash:
          signPreHashDerand(prm, sk, unhex(t["message"].getStr), preHashOf(t["hashAlg"].getStr),
                            unhex(t["context"].getStr), rnd)
        elif externalMu: signMu(prm, sk, unhex(t["mu"].getStr), rnd)
        elif not external: signInternal(prm, sk, unhex(t["message"].getStr), rnd)
        else: signDerand(prm, sk, unhex(t["message"].getStr), unhex(t["context"].getStr), rnd)
      doAssert hex(sig) == want["signature"].getStr, "signature mismatch tc " & $t["tcId"]
      inc signs

block sigVer:
  let p = load("mldsa-sigVer-FIPS204.prompt.json")
  let e = load("mldsa-sigVer-FIPS204.expectedResults.json")
  for gi, g in p["testGroups"].getElems:
    let prm = params(g["parameterSet"].getStr)
    let external = g["signatureInterface"].getStr == "external"
    let preHash = external and g["preHash"].getStr == "preHash"
    let externalMu = not external and g["externalMu"].getBool
    for ti, t in g["tests"].getElems:
      let want = e["testGroups"][gi]["tests"][ti]
      doAssert want["tcId"].getInt == t["tcId"].getInt
      let pk = unhex(t["pk"].getStr)
      let sig = unhex(t["signature"].getStr)
      let ok =
        if preHash:
          verifyPreHash(prm, pk, unhex(t["message"].getStr), sig, preHashOf(t["hashAlg"].getStr),
                        unhex(t["context"].getStr))
        elif externalMu: verifyMu(prm, pk, unhex(t["mu"].getStr), sig)
        elif not external: verifyInternal(prm, pk, unhex(t["message"].getStr), sig)
        else: verify(prm, pk, unhex(t["message"].getStr), sig, unhex(t["context"].getStr))
      doAssert ok == want["testPassed"].getBool, "verification mismatch tc " & $t["tcId"]
      if not ok: inc rejects
      inc verifies

echo "OK: ", keyGens, " key generations, ", signs, " signatures, ", verifies, " verifications (",
     rejects, " invalid signatures rejected)"
