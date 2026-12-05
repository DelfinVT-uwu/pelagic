## ML-DSA against OpenSSL, an independent implementation, through its command
## line: the same seed gives the same public key; deterministic signatures are
## byte-identical; each side verifies the other's hedged signatures, with and
## without a context string; both reject a signature with one flipped bit.
## Skipped when OpenSSL has no ML-DSA or PELAGIC_NO_OPENSSL is set.
import std/[os, osproc, strutils, random]
import ../src/pelagic/mldsa

proc hex(b: openArray[byte]): string =
  for x in b: result.add x.toHex(2).toLowerAscii

proc sh(cmd: string): int = execCmdEx(cmd & " 2>/dev/null")[1]

if getEnv("PELAGIC_NO_OPENSSL").len > 0 or sh("openssl genpkey -algorithm ML-DSA-44 -out /dev/null") != 0:
  echo "OK: skipped (OpenSSL with ML-DSA not available)"
  quit 0

let dir = getTempDir() / "pelagic-mldsa-" & $getCurrentProcessId()
createDir dir

var rng = initRand(2044)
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
for prm in [MlDsa44, MlDsa65, MlDsa87]:
  for round in 0 ..< 6:
    let seed = rb(32)
    let (pk, sk) = keyGenDerand(prm, seed)
    let key = dir / "key.pem"
    let pub = dir / "pub.pem"
    doAssert sh("openssl genpkey -algorithm " & prm.name & " -pkeyopt hexseed:" & hex(seed) & " -out " & key) == 0
    doAssert sh("openssl pkey -in " & key & " -pubout -out " & pub) == 0
    discard sh("openssl pkey -in " & key & " -pubout -outform DER -out " & dir / "pub.der")
    let spki = read(dir / "pub.der")
    doAssert spki[spki.len - pk.len .. ^1] == pk, prm.name & ": public key differs from OpenSSL"
    inc checks

    let msg = rb(rng.rand(300))
    let ctx = if round mod 2 == 0: newSeq[byte]() else: rb(1 + rng.rand(20))
    let mf = write("msg", if msg.len == 0: @[byte 0] else: msg)
    let msgBytes = read(mf)
    let ctxOpt = if ctx.len == 0: "" else: " -pkeyopt hexcontext-string:" & hex(ctx)
    let sf = dir / "sig"

    doAssert sh("openssl pkeyutl -sign -inkey " & key & " -rawin -in " & mf & ctxOpt &
                " -pkeyopt deterministic:1 -out " & sf) == 0
    doAssert read(sf) == signDerand(prm, sk, msgBytes, ctx), prm.name & ": deterministic signature differs"
    inc checks

    let mine = sign(prm, sk, msgBytes, ctx)
    let mineFile = write("mine.sig", mine)
    doAssert sh("openssl pkeyutl -verify -pubin -inkey " & pub & " -rawin -in " & mf & ctxOpt &
                " -sigfile " & mineFile) == 0, prm.name & ": OpenSSL rejects our signature"
    inc checks

    doAssert sh("openssl pkeyutl -sign -inkey " & key & " -rawin -in " & mf & ctxOpt & " -out " & sf) == 0
    doAssert verify(prm, pk, msgBytes, read(sf), ctx), prm.name & ": we reject OpenSSL's signature"
    inc checks

    var bad = mine
    let bit = rng.rand(bad.len * 8 - 1)
    bad[bit div 8] = bad[bit div 8] xor byte(1 shl (bit mod 8))
    let badFile = write("bad.sig", bad)
    doAssert not verify(prm, pk, msgBytes, bad, ctx)
    doAssert sh("openssl pkeyutl -verify -pubin -inkey " & pub & " -rawin -in " & mf & ctxOpt &
                " -sigfile " & badFile) != 0, prm.name & ": OpenSSL accepts a corrupted signature"
    inc checks

removeDir dir
echo "OK: ", checks, " cross-checks with OpenSSL (public key, deterministic signature, both verify directions, corrupted signature) for ML-DSA-44/65/87"
