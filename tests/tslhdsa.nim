## SLH-DSA against the official NIST ACVP vectors for FIPS 205: key
## generation from seeds, signature generation (deterministic and hedged;
## external, internal and pre-hash interfaces) and verification, including the
## invalid signatures. The signature vectors are large and are fetched by
## tests/fetch_vectors.sh; without them only key generation runs. By default
## the first PELAGIC_SLH_PER_GROUP (default 2) cases of each group are used;
## set it to 0 for all of them. PELAGIC_SLH_ONLY=128f restricts the run to
## parameter sets whose name contains that text.
import std/[json, strutils, os]
import ../src/pelagic/slhdsa

proc unhex(s: string): seq[byte] =
  for i in countup(0, s.len - 2, 2):
    result.add byte(parseHexInt(s[i .. i + 1]))

proc hex(b: openArray[byte]): string =
  for x in b: result.add x.toHex(2).toUpperAscii

proc params(name: string): SlhParams =
  for p in AllSlhDsa:
    if p.name == name: return p
  raise newException(ValueError, name)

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

let dir = "tests/vectors/acvp/"
proc load(name: string): JsonNode = parseJson(readFile(dir & name))
let perGroup = parseInt(getEnv("PELAGIC_SLH_PER_GROUP", "2"))
let only = getEnv("PELAGIC_SLH_ONLY")

proc wanted(name: string): bool = only.len == 0 or only in name

var keyGens, signs, verifies, rejects = 0

block keyGen:
  let p = load("slhdsa-keyGen-FIPS205.prompt.json")
  let e = load("slhdsa-keyGen-FIPS205.expectedResults.json")
  for gi, g in p["testGroups"].getElems:
    let prm = params(g["parameterSet"].getStr)
    if not wanted(prm.name): continue
    for ti, t in g["tests"].getElems:
      let want = e["testGroups"][gi]["tests"][ti]
      doAssert want["tcId"].getInt == t["tcId"].getInt
      let (pk, sk) = keyGenDerand(prm, unhex(t["skSeed"].getStr), unhex(t["skPrf"].getStr),
                                  unhex(t["pkSeed"].getStr))
      doAssert hex(pk) == want["pk"].getStr, prm.name & " pk mismatch tc " & $t["tcId"]
      doAssert hex(sk) == want["sk"].getStr, prm.name & " sk mismatch tc " & $t["tcId"]
      inc keyGens

if fileExists(dir & "slhdsa-sigGen-FIPS205.prompt.json"):
  block sigGen:
    let p = load("slhdsa-sigGen-FIPS205.prompt.json")
    let e = load("slhdsa-sigGen-FIPS205.expectedResults.json")
    for gi, g in p["testGroups"].getElems:
      let prm = params(g["parameterSet"].getStr)
      if not wanted(prm.name): continue
      let deterministic = g["deterministic"].getBool
      let external = g["signatureInterface"].getStr == "external"
      let preHash = external and g["preHash"].getStr == "preHash"
      for ti, t in g["tests"].getElems:
        if perGroup > 0 and ti >= perGroup: break
        let want = e["testGroups"][gi]["tests"][ti]
        doAssert want["tcId"].getInt == t["tcId"].getInt
        let sk = unhex(t["sk"].getStr)
        let rnd = if deterministic: newSeq[byte]() else: unhex(t["additionalRandomness"].getStr)
        let msg = unhex(t["message"].getStr)
        let sig =
          if preHash: signPreHashDerand(prm, sk, msg, preHashOf(t["hashAlg"].getStr), unhex(t["context"].getStr), rnd)
          elif external: signDerand(prm, sk, msg, unhex(t["context"].getStr), rnd)
          else: signInternal(prm, sk, msg, if deterministic: sk[2 * prm.n ..< 3 * prm.n] else: rnd)
        doAssert hex(sig) == want["signature"].getStr, prm.name & " signature mismatch tc " & $t["tcId"]
        inc signs

if fileExists(dir & "slhdsa-sigVer-FIPS205.prompt.json"):
  block sigVer:
    let p = load("slhdsa-sigVer-FIPS205.prompt.json")
    let e = load("slhdsa-sigVer-FIPS205.expectedResults.json")
    for gi, g in p["testGroups"].getElems:
      let prm = params(g["parameterSet"].getStr)
      if not wanted(prm.name): continue
      let external = g["signatureInterface"].getStr == "external"
      let preHash = external and g["preHash"].getStr == "preHash"
      for ti, t in g["tests"].getElems:
        if perGroup > 0 and ti >= perGroup: break
        let want = e["testGroups"][gi]["tests"][ti]
        doAssert want["tcId"].getInt == t["tcId"].getInt
        let pk = unhex(t["pk"].getStr)
        let sig = unhex(t["signature"].getStr)
        let msg = unhex(t["message"].getStr)
        let ok =
          if preHash: verifyPreHash(prm, pk, msg, sig, preHashOf(t["hashAlg"].getStr), unhex(t["context"].getStr))
          elif external: verify(prm, pk, msg, sig, unhex(t["context"].getStr))
          else: verifyInternal(prm, pk, msg, sig)
        doAssert ok == want["testPassed"].getBool, prm.name & " verification mismatch tc " & $t["tcId"]
        if not ok: inc rejects
        inc verifies

echo "OK: ", keyGens, " key generations, ", signs, " signatures, ", verifies, " verifications (", rejects,
     " invalid signatures rejected)",
     if signs == 0: " [signature vectors not fetched: run tests/fetch_vectors.sh]" else: ""
