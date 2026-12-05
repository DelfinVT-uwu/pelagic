## Falcon against the Falcon reference code (via the reference). Key generation from
## the same seed gives the identical key pair, and signing with the same key,
## nonce and seed gives the identical signature; its signatures verify;
## thousands of altered signatures, keys and messages get the same verdict from
## both. Needs build/falcon_oracle_{9,10}; see
## tests/oracle/build_falcon_oracle.sh. Skipped when they are missing.
import std/[osproc, strutils, random, os]
import ../src/pelagic/falcon

proc hex(b: openArray[byte]): string =
  for x in b: result.add x.toHex(2).toLowerAscii

proc unhex(s: string): seq[byte] =
  for i in countup(0, s.len - 2, 2):
    result.add byte(parseHexInt(s[i .. i + 1]))

if not (fileExists("build/falcon_oracle_9") and fileExists("build/falcon_oracle_10")):
  echo "SKIPPED: build/falcon_oracle_{9,10} not found (tests/oracle/build_falcon_oracle.sh)"
  quit 0

var rng = initRand(2206)
proc rb(n: int): seq[byte] =
  result = newSeq[byte](n)
  for i in 0 ..< n: result[i] = byte(rng.rand(255))

proc field(output, name: string): string =
  for line in output.splitLines:
    if line.startsWith(name & "="): return line[name.len + 1 .. ^1]

proc theirVerify(logn: int, pk, sig, msg: seq[byte]): bool =
  execCmdEx("build/falcon_oracle_" & $logn & " verify " & hex(pk) & " " & hex(sig) & " " & (if msg.len == 0: "00" else: hex(msg))).output.strip == "1"

var accepted, compared, signed, generated = 0
# Many more key generations, cheap ones first: the acceptance tests of the
# candidate pair (norm bound, Gaussian bound, NTRU solution) are decided by
# rare values, so the draws of a few keys do not exercise their edges.
for (logn, p, count) in [(9, Falcon512, 250), (10, Falcon1024, 40)]:
  for _ in 0 ..< count:
    let seed = rb(48)
    let kg = execCmdEx("build/falcon_oracle_" & $logn & " keygen " & hex(seed)).output
    let mineKeys = keyGenDerand(p, seed)
    doAssert hex(mineKeys.publicKey) == field(kg, "pk") and hex(mineKeys.secretKey) == field(kg, "sk"),
      p.name & ": key pair differs from the reference for the same seed"
    inc generated

for (logn, p) in [(9, Falcon512), (10, Falcon1024)]:
  for round in 0 ..< 3:
    let seed = rb(48)
    let kg = execCmdEx("build/falcon_oracle_" & $logn & " keygen " & hex(seed)).output
    let pk = unhex(field(kg, "pk"))
    let sk = field(kg, "sk")
    doAssert pk.len == p.publicKeyBytes
    let mineKeys = keyGenDerand(p, seed)
    doAssert hex(mineKeys.publicKey) == hex(pk) and hex(mineKeys.secretKey) == sk,
      p.name & ": key pair differs from the reference for the same seed"
    inc generated
    for _ in 0 ..< 40:
      let msg = rb(rng.rand(1 .. 200))
      let sg = execCmdEx("build/falcon_oracle_" & $logn & " sign " & sk & " " & hex(rb(88)) & " " & hex(msg)).output
      let sig = unhex(field(sg, "sig"))
      doAssert verify(p, pk, msg, sig), p.name & ": a reference signature does not verify"
      inc accepted

      let randomness = rb(88)
      let sg2 = execCmdEx("build/falcon_oracle_" & $logn & " sign " & sk & " " & hex(randomness) & " " & hex(msg)).output
      let theirs = unhex(field(sg2, "sig"))
      let mine = signDerand(p, unhex(sk), msg, randomness[0 ..< 40], randomness[40 ..< 88])
      doAssert mine == theirs, p.name & ": signature differs from the reference with the same randomness"
      doAssert theirVerify(logn, pk, mine, msg), p.name & ": the reference rejects a signature made here"
      inc signed

      var other = msg
      other[0] = other[0] xor 1
      doAssert not verify(p, pk, other, sig), p.name & ": accepted a signature for another message"
      doAssert not verify(p, pk, msg, sig[0 ..< sig.high]), p.name & ": accepted a truncated signature"
      doAssert not verify(p, pk, msg, sig & @[byte 0]), p.name & ": accepted trailing bytes"
      doAssert not verify(p, pk, msg, @[]), p.name & ": accepted an empty signature"
      doAssert not verify(p, pk[0 ..< pk.high], msg, sig), p.name & ": accepted a short key"

      # random alterations: both implementations must agree, whatever the verdict
      for trial in 0 ..< 40:
        var s = sig
        var k = pk
        var m = msg
        case trial mod 4
        of 0: s[rng.rand(s.high)] = s[rng.rand(s.high)] xor byte(1 shl rng.rand(7))
        of 1: s[rng.rand(1 .. s.high)] = byte(rng.rand(255))
        of 2: k[rng.rand(k.high)] = k[rng.rand(k.high)] xor byte(1 shl rng.rand(7))
        else: m = rb(rng.rand(0 .. 40))
        doAssert verify(p, k, m, s) == theirVerify(logn, k, s, m),
          p.name & ": verdict differs from the reference after an alteration"
        inc compared

echo "OK: ", generated, " key pairs and ", signed, " signatures identical to the reference, ", accepted, " reference signatures verify (both degrees), ", compared, " altered inputs give the reference's verdict"
