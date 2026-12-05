## Official ML-KEM test vectors:
##  - NIST ACVP-Server (usnistgov/ACVP-Server, gen-val/json-files): key
##    generation, encapsulation, decapsulation (including implicit rejection),
##    and the encapsulation / decapsulation key checks. Public domain (US
##    government work).
##  - C2SP/CCTV ML-KEM (CC0, written against the FIPS 203 initial draft): the
##    intermediate-value files (encapsulation and decapsulation values),
##    "strcmp" (decapsulation edge case), "unluckysample" (rejection sampling
##    that needs many XOF reads), and "modulus" (invalid encapsulation keys,
##    all of which must be rejected).
import std/[json, os, osproc, strutils, tables]
import ../src/pelagic/mlkem

proc unhex(s: string): seq[byte] =
  for i in countup(0, s.len - 2, 2):
    result.add byte(parseHexInt(s[i .. i + 1]))

proc hex(b: openArray[byte]): string =
  for x in b: result.add x.toHex(2).toLowerAscii

proc params(name: string): MlKemParams =
  case name
  of "ML-KEM-512": MlKem512
  of "ML-KEM-768": MlKem768
  of "ML-KEM-1024": MlKem1024
  else: raise newException(ValueError, name)

var counts = initOrderedTable[string, int]()
template count(what: string) = counts[what] = counts.getOrDefault(what) + 1

proc acvp(name: string) =
  let prompt = parseFile("tests/vectors/acvp" / name & ".prompt.json")
  let expected = parseFile("tests/vectors/acvp" / name & ".expectedResults.json")
  for gi, g in prompt["testGroups"].elems:
    let p = params(g["parameterSet"].getStr)
    let fn = if g.hasKey("function"): g["function"].getStr else: "keyGen"
    doAssert expected["testGroups"][gi]["tgId"].getInt == g["tgId"].getInt
    for ti, t in g["tests"].elems:
      let e = expected["testGroups"][gi]["tests"][ti]
      doAssert e["tcId"].getInt == t["tcId"].getInt
      let id = name & " " & g["parameterSet"].getStr & " " & fn & " tc " & $t["tcId"].getInt
      case fn
      of "keyGen":
        let (ek, dk) = keyGenDerand(p, unhex(t["d"].getStr), unhex(t["z"].getStr))
        doAssert hex(ek) == e["ek"].getStr.toLowerAscii, id & ": ek"
        doAssert hex(dk) == e["dk"].getStr.toLowerAscii, id & ": dk"
      of "encapsulation":
        let (ct, ss) = encapsDerand(p, unhex(t["ek"].getStr), unhex(t["m"].getStr))
        doAssert hex(ct) == e["c"].getStr.toLowerAscii, id & ": ciphertext"
        doAssert hex(ss) == e["k"].getStr.toLowerAscii, id & ": shared secret"
      of "decapsulation":
        let ss = decaps(p, unhex(t["dk"].getStr), unhex(t["c"].getStr))
        doAssert hex(ss) == e["k"].getStr.toLowerAscii, id & ": shared secret"
      of "decapsulationKeyCheck":
        doAssert isValidDecapsulationKey(p, unhex(t["dk"].getStr)) == e["testPassed"].getBool, id
      of "encapsulationKeyCheck":
        doAssert isValidEncapsulationKey(p, unhex(t["ek"].getStr)) == e["testPassed"].getBool, id
      else: raise newException(ValueError, fn)
      count("ACVP " & fn)

proc fields(path: string): Table[string, string] =
  for line in lines(path):
    let i = line.find(" = ")
    if i > 0:
      let k = line[0 ..< i]
      if k in ["d", "z", "ek", "dk", "m", "c", "K"]:
        result[k] = line[i + 3 .. ^1]

proc cctvEndToEnd(kind, size: string, p: MlKemParams) =
  let f = fields("tests/vectors/cctv" / kind & "-" & size & ".txt")
  let id = "CCTV " & kind & " ML-KEM-" & size
  # Key generation is deliberately not checked against these files. They date
  # from December 2023 and follow FIPS 203 ipd (the initial draft), where
  # K-PKE.KeyGen hashed `d`; the final standard hashes `d || k`. Key generation
  # is covered by the NIST ACVP vectors for the final standard instead. With
  # the draft behaviour swapped in, every vector in these files passes too
  # (checked once: 2,604 of 2,604), so the rest of the algorithm is identical.
  if "m" in f:
    let (ct, ss) = encapsDerand(p, unhex(f["ek"]), unhex(f["m"]))
    doAssert hex(ct) == f["c"], id & ": ciphertext"
    doAssert hex(ss) == f["K"], id & ": shared secret"
  doAssert hex(decaps(p, unhex(f["dk"]), unhex(f["c"]))) == f["K"], id & ": decaps"
  count("CCTV " & kind)

proc cctvModulus(size: string, p: MlKemParams) =
  # PELAGIC_NO_PROC=1 skips this part: it spawns `gzip`, and UBSan reports a
  # problem inside the standard library's process code, which we want out of
  # the way when sanitizing our own code.
  if getEnv("PELAGIC_NO_PROC") != "": return
  let (text, code) = execCmdEx("gzip -dc tests/vectors/cctv/modulus-" & size & ".txt.gz")
  doAssert code == 0, "gzip is needed to read the modulus vectors"
  var n = 0
  for line in text.splitLines:
    if line.len == 0: continue
    doAssert not isValidEncapsulationKey(p, unhex(line)), "CCTV modulus ML-KEM-" & size & ": invalid key accepted"
    doAssertRaises(MlKemError):
      discard encapsDerand(p, unhex(line), newSeq[byte](32))
    inc n
  count("CCTV modulus (invalid ek rejected)")
  counts["CCTV modulus (invalid ek rejected)"] += n - 1

acvp("keyGen-FIPS203")
acvp("encapDecap-FIPS203")
for (size, p) in [("512", MlKem512), ("768", MlKem768), ("1024", MlKem1024)]:
  cctvEndToEnd("intermediate", size, p)
  cctvEndToEnd("strcmp", size, p)
  cctvEndToEnd("unluckysample", size, p)
  cctvModulus(size, p)

var total = 0
for k, v in counts:
  echo "  ", k.alignLeft(42), v
  total += v
echo "OK: ", total, " official test vectors pass"
