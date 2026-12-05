## X25519MLKEM768 against OpenSSL's implementation of the same group, through
## the small C oracle in tests/oracle (build/hybrid_oracle). Keys, ciphertexts
## and secrets must be interchangeable in both directions, including the
## implicit rejection of a tampered ML-KEM ciphertext.
import std/[os, osproc, strutils, random, tables]
import ../src/pelagic/[hybrid, x25519, mlkem]

proc unhex(s: string): seq[byte] =
  for i in countup(0, s.len - 2, 2):
    result.add byte(parseHexInt(s[i .. i + 1]))

proc hex(b: openArray[byte]): string =
  for x in b: result.add x.toHex(2).toLowerAscii

let oracleBin = "build" / "hybrid_oracle"

proc oracle(args: varargs[string]): Table[string, string] =
  let (output, code) = execCmdEx(oracleBin & " " & args.join(" "))
  doAssert code == 0, "oracle failed: " & args.join(" ")[0 .. 20]
  for line in output.splitLines:
    let i = line.find('=')
    if i > 0: result[line[0 ..< i]] = line[i + 1 .. ^1]

var rng = initRand(768)
proc rb(n: int): seq[byte] =
  result = newSeq[byte](n)
  for i in 0 ..< n: result[i] = byte(rng.rand(255))

var checks = 0
for round in 0 ..< 20:
  let (pub, priv) = hybridKeyGenDerand(rb(32), rb(32), rb(32))
  doAssert pub.len == HybridPublicBytes and priv.len == HybridPrivateBytes

  let own = hybridEncapsDerand(pub, rb(32), rb(32))
  doAssert own.ciphertext.len == HybridCiphertextBytes
  doAssert own.sharedSecret.len == HybridSecretBytes
  doAssert hybridDecaps(priv, own.ciphertext) == own.sharedSecret

  if fileExists(oracleBin):
    let theirs = oracle("encap", hex(pub))
    doAssert hex(hybridDecaps(priv, unhex(theirs["ct"]))) == theirs["ss"], "cannot open OpenSSL ciphertext"

    let o = oracle("decap", hex(priv), hex(own.ciphertext))
    doAssert o["ss"] == hex(own.sharedSecret), "OpenSSL cannot open our ciphertext"

    var bad = own.ciphertext
    bad[round * 31 mod 1088] = bad[round * 31 mod 1088] xor 1
    let rejected = oracle("decap", hex(priv), hex(bad))
    doAssert rejected["ss"] == hex(hybridDecaps(priv, bad)), "implicit rejection differs"
    doAssert rejected["ss"] != hex(own.sharedSecret)

    let k = oracle("keygen")
    let theirPub = unhex(k["pub"])
    let mine = hybridEncaps(theirPub)
    doAssert oracle("decap", k["priv"], hex(mine.ciphertext))["ss"] == hex(mine.sharedSecret),
      "OpenSSL key: our encapsulation not accepted"
    doAssert hex(hybridDecaps(unhex(k["priv"]), mine.ciphertext)) == hex(mine.sharedSecret),
      "OpenSSL key: our decapsulation differs"
    inc checks

doAssertRaises(HybridError): discard hybridEncaps(newSeq[byte](10))
doAssertRaises(HybridError): discard hybridDecaps(newSeq[byte](10), newSeq[byte](1120))
let (_, p2) = hybridKeyGen()
var lowOrder = newSeq[byte](1120)
doAssertRaises(X25519Error): discard hybridDecaps(p2, lowOrder)

echo "OK: 20 own round trips; ", checks, " rounds of 5 cross-checks with OpenSSL",
     if checks == 0: " [oracle not built: cross-checks skipped]" else: ""
