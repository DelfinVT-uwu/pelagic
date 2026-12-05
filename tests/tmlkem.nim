## ML-KEM tests. The main check is cross-validation against OpenSSL's ML-KEM
## (an independent implementation): same keys from the same seed, and
## ciphertexts that each side can open.
import std/[os, osproc, strutils, random]
import ../src/pelagic/mlkem

proc hex(b: openArray[byte]): string =
  for x in b: result.add x.toHex(2).toLowerAscii

proc readBytes(path: string): seq[byte] =
  for c in readFile(path): result.add byte(c)

proc writeBytes(path: string, b: openArray[byte]) =
  var s = newString(b.len)
  for i, x in b: s[i] = char(x)
  writeFile(path, s)

proc sh(cmd: string) =
  let (o, code) = execCmdEx(cmd)
  doAssert code == 0, cmd & "\n" & o

# PELAGIC_NO_OPENSSL=1 skips the cross-checks (used for sanitizer runs, so the
# code under test is only ours and not the process-spawning code of the stdlib).
let hasOpenssl = getEnv("PELAGIC_NO_OPENSSL") == "" and findExe("openssl") != "" and
  execCmdEx("openssl list -kem-algorithms").output.contains("ML-KEM-768")

let tmp = getTempDir() / "pelagic_mlkem_test"
createDir tmp

var rng = initRand(2026)
proc rb(n: int): seq[byte] =
  result = newSeq[byte](n)
  for i in 0 ..< n: result[i] = byte(rng.rand(255))

const sets = [("ML-KEM-512", MlKem512), ("ML-KEM-768", MlKem768), ("ML-KEM-1024", MlKem1024)]
var crossChecks = 0
var roundTrips = 0

for (name, p) in sets:
  # sizes from FIPS 203 table 3
  doAssert (ekBytes(p), dkBytes(p), ctBytes(p)) ==
    (case name
     of "ML-KEM-512": (800, 1632, 768)
     of "ML-KEM-768": (1184, 2400, 1088)
     else: (1568, 3168, 1568))

  for round in 0 ..< 12:
    let d = rb(32)
    let z = rb(32)
    let (ek, dk) = keyGenDerand(p, d, z)
    doAssert ek.len == ekBytes(p) and dk.len == dkBytes(p)

    # own round trip
    let m = rb(32)
    let (ct, ss) = encapsDerand(p, ek, m)
    doAssert ct.len == ctBytes(p)
    doAssert decaps(p, dk, ct) == ss
    inc roundTrips

    # implicit rejection: a tampered ciphertext gives a different, stable secret
    var bad = ct
    bad[round * 7 mod bad.len] = bad[round * 7 mod bad.len] xor 0x01
    let rej = decaps(p, dk, bad)
    doAssert rej != ss
    doAssert rej == decaps(p, dk, bad)

    if hasOpenssl:
      let seedHex = hex(d) & hex(z)
      sh "openssl genpkey -algorithm " & name & " -pkeyopt hexseed:" & seedHex &
         " -out " & (tmp / "k.pem")
      sh "openssl pkey -in " & (tmp / "k.pem") & " -pubout -outform DER -out " & (tmp / "pub.der")
      sh "openssl pkey -in " & (tmp / "k.pem") & " -pubout -out " & (tmp / "pub.pem")
      # 1) same public key from the same seed (SPKI header is 22 bytes)
      let der = readBytes(tmp / "pub.der")
      doAssert der[der.len - ekBytes(p) .. ^1] == ek, name & ": public key differs from OpenSSL"
      # 2) OpenSSL encapsulates, we decapsulate
      sh "openssl pkeyutl -encap -pubin -inkey " & (tmp / "pub.pem") &
         " -out " & (tmp / "ct.bin") & " -secret " & (tmp / "ss.bin")
      let ossCt = readBytes(tmp / "ct.bin")
      let ossSs = readBytes(tmp / "ss.bin")
      doAssert @(decaps(p, dk, ossCt)) == ossSs, name & ": cannot open OpenSSL ciphertext"
      # 3) we encapsulate, OpenSSL decapsulates
      writeBytes(tmp / "mine.bin", ct)
      sh "openssl pkeyutl -decap -inkey " & (tmp / "k.pem") & " -in " & (tmp / "mine.bin") &
         " -secret " & (tmp / "ss2.bin")
      doAssert readBytes(tmp / "ss2.bin") == @ss, name & ": OpenSSL cannot open our ciphertext"
      # 4) tampered ciphertext: both sides derive the same rejection secret
      writeBytes(tmp / "bad.bin", bad)
      sh "openssl pkeyutl -decap -inkey " & (tmp / "k.pem") & " -in " & (tmp / "bad.bin") &
         " -secret " & (tmp / "ss3.bin")
      doAssert readBytes(tmp / "ss3.bin") == @rej, name & ": implicit rejection differs"
      inc crossChecks

  # input validation
  doAssertRaises(MlKemError): discard decaps(p, newSeq[byte](10), newSeq[byte](ctBytes(p)))
  let (ek0, dk0) = keyGenDerand(p, rb(32), rb(32))
  doAssertRaises(MlKemError): discard decaps(p, dk0, newSeq[byte](5))
  var badEk = ek0
  badEk[0] = 0xff; badEk[1] = 0xff   # coefficient >= q
  doAssertRaises(MlKemError): discard encapsDerand(p, badEk, rb(32))
  # random keygen/encaps wrappers
  let (ekr, dkr) = keyGen(p)
  let (ctr, ssr) = encaps(p, ekr)
  doAssert decaps(p, dkr, ctr) == ssr

echo "OK: ", roundTrips, " round trips; ", crossChecks, " OpenSSL cross-checks (4 each)",
     if hasOpenssl: "" else: " [OpenSSL with ML-KEM not found: cross-checks skipped]"
