## SLH-DSA against OpenSSL, an independent implementation, through its command
## line: the same seeds give the same public key, deterministic signatures are
## byte-identical, each side verifies the other's hedged signatures with and
## without a context string, and both reject a corrupted signature. Covers the
## six fast parameter sets and the two smallest slow ones. Skipped when OpenSSL
## has no SLH-DSA or PELAGIC_NO_OPENSSL is set.
import std/[os, osproc, strutils, random]
import ../src/pelagic/slhdsa

proc hex(b: openArray[byte]): string =
  for x in b: result.add x.toHex(2).toLowerAscii

proc sh(cmd: string): int = execCmdEx(cmd & " 2>/dev/null")[1]

if getEnv("PELAGIC_NO_OPENSSL").len > 0 or sh("openssl genpkey -algorithm SLH-DSA-SHA2-128f -out /dev/null") != 0:
  echo "OK: skipped (OpenSSL with SLH-DSA not available)"
  quit 0

let dir = getTempDir() / "pelagic-slhdsa-" & $getCurrentProcessId()
createDir dir
var rng = initRand(205)
proc rb(n: int): seq[byte] =
  result = newSeq[byte](n)
  for i in 0 ..< n: result[i] = byte(rng.rand(255))

proc write(name: string, b: openArray[byte]): string =
  result = dir / name
  var f = open(result, fmWrite)
  discard f.writeBuffer(unsafeAddr b[0], b.len)
  f.close()

proc read(path: string): seq[byte] =
  for c in readFile(path): result.add byte(c)

var checks = 0
for prm in AllSlhDsa:
  let slow = prm.name.endsWith("s")
  if slow and not prm.name.endsWith("128s"): continue
  for round in 0 ..< (if slow: 1 else: 3):
    let skSeed = rb(prm.n)
    let skPrf = rb(prm.n)
    let pkSeed = rb(prm.n)
    let (pk, sk) = keyGenDerand(prm, skSeed, skPrf, pkSeed)
    let key = dir / "key.pem"
    let pub = dir / "pub.pem"
    doAssert sh("openssl genpkey -algorithm " & prm.name & " -pkeyopt hexseed:" & hex(skSeed & skPrf & pkSeed) &
                " -out " & key) == 0
    doAssert sh("openssl pkey -in " & key & " -pubout -out " & pub) == 0
    doAssert sh("openssl pkey -in " & key & " -pubout -outform DER -out " & dir / "pub.der") == 0
    let spki = read(dir / "pub.der")
    doAssert spki[spki.len - pk.len .. ^1] == pk, prm.name & ": public key differs from OpenSSL"
    inc checks

    let msg = rb(1 + rng.rand(300))
    let ctx = if round mod 2 == 0: newSeq[byte]() else: rb(1 + rng.rand(20))
    let mf = write("msg", msg)
    let ctxOpt = if ctx.len == 0: "" else: " -pkeyopt hexcontext-string:" & hex(ctx)
    let sf = dir / "sig"

    doAssert sh("openssl pkeyutl -sign -inkey " & key & " -rawin -in " & mf & ctxOpt &
                " -pkeyopt deterministic:1 -out " & sf) == 0
    doAssert read(sf) == signDerand(prm, sk, msg, ctx), prm.name & ": deterministic signature differs"
    inc checks

    let mine = sign(prm, sk, msg, ctx)
    doAssert sh("openssl pkeyutl -verify -pubin -inkey " & pub & " -rawin -in " & mf & ctxOpt &
                " -sigfile " & write("mine.sig", mine)) == 0, prm.name & ": OpenSSL rejects our signature"
    inc checks

    doAssert sh("openssl pkeyutl -sign -inkey " & key & " -rawin -in " & mf & ctxOpt & " -out " & sf) == 0
    doAssert verify(prm, pk, msg, read(sf), ctx), prm.name & ": we reject OpenSSL's signature"
    inc checks

    var bad = mine
    let at = rng.rand(bad.len - 1)
    bad[at] = bad[at] xor byte(1 shl rng.rand(7))
    doAssert not verify(prm, pk, msg, bad, ctx)
    doAssert sh("openssl pkeyutl -verify -pubin -inkey " & pub & " -rawin -in " & mf & ctxOpt &
                " -sigfile " & write("bad.sig", bad)) != 0, prm.name & ": OpenSSL accepts a corrupted signature"
    inc checks

removeDir dir
echo "OK: ", checks, " cross-checks with OpenSSL (public key, deterministic signature, both verify directions, corrupted signature)"
