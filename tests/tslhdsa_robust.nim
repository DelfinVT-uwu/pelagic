## SLH-DSA robustness on the six fast parameter sets: hedged and deterministic
## round trips; every byte of one SHA2-128f signature, and a stride of bytes of
## the others, altered one at a time must be rejected; wrong key, message,
## context, hash, and lengths must be rejected without raising.
import std/[random, strutils]
import ../src/pelagic/slhdsa

var rng = initRand(2055)
proc rb(n: int): seq[byte] =
  result = newSeq[byte](n)
  for i in 0 ..< n: result[i] = byte(rng.rand(255))

var trips, rejections = 0
for prm in AllSlhDsa:
  if not prm.name.endsWith("f"): continue
  let (pk, sk) = keyGen(prm)
  let (pk2, _) = keyGen(prm)
  doAssert pk.len == prm.publicKeyBytes and sk.len == prm.privateKeyBytes

  for _ in 0 ..< 2:
    let msg = rb(rng.rand(300))
    let ctx = rb(rng.rand(255))
    let sig = sign(prm, sk, msg, ctx)
    doAssert sig.len == prm.signatureBytes
    doAssert verify(prm, pk, msg, sig, ctx)
    doAssert signDerand(prm, sk, msg, ctx) == signDerand(prm, sk, msg, ctx), "deterministic mode must repeat"
    doAssert sig != sign(prm, sk, msg, ctx), "hedged signatures must differ"
    inc trips

  let msg = rb(64)
  let sig = sign(prm, sk, msg, [byte 7])
  let stride = if prm.name == "SLH-DSA-SHA2-128f": 1 else: 29
  var i = 0
  while i < sig.len:
    var bad = sig
    bad[i] = bad[i] xor byte(1 shl rng.rand(7))
    doAssert not verify(prm, pk, msg, bad, [byte 7]), prm.name & ": accepted a signature altered at byte " & $i
    inc rejections
    i += stride
  var last = sig
  last[last.high] = last[last.high] xor 0x80
  doAssert not verify(prm, pk, msg, last, [byte 7])
  doAssert not verify(prm, pk2, msg, sig, [byte 7]), "accepted under another key"
  doAssert not verify(prm, pk, rb(64), sig, [byte 7]), "accepted for another message"
  doAssert not verify(prm, pk, msg, sig, [byte 8]), "accepted under another context"
  doAssert not verify(prm, pk, msg, sig), "accepted without the context"
  doAssert not verify(prm, pk, msg, sig[0 ..< sig.high], [byte 7])
  doAssert not verify(prm, pk, msg, sig & @[byte 0], [byte 7])
  doAssert not verify(prm, pk, msg, newSeq[byte](0), [byte 7])
  doAssert not verify(prm, pk[0 ..< pk.high], msg, sig, [byte 7])
  doAssert not verify(prm, pk, msg, sig, newSeq[byte](256))
  doAssertRaises(SlhDsaError): discard sign(prm, sk, msg, newSeq[byte](256))
  doAssertRaises(SlhDsaError): discard sign(prm, sk[0 ..< sk.high], msg)
  doAssertRaises(SlhDsaError): discard keyGenDerand(prm, newSeq[byte](prm.n - 1), rb(prm.n), rb(prm.n))

  for hash in [phSha256, phSha512, phSha3_256, phShake256]:
    let ps = signPreHash(prm, sk, msg, hash, [byte 1])
    doAssert verifyPreHash(prm, pk, msg, ps, hash, [byte 1])
    doAssert not verify(prm, pk, msg, ps, [byte 1]), "pre-hash and pure signatures must not be interchangeable"
    doAssert not verifyPreHash(prm, pk, msg, sig, hash, [byte 1])
    doAssert not verifyPreHash(prm, pk, msg, ps, phSha384, [byte 1])

echo "OK: ", trips, " round trips, ", rejections, " single-byte alterations rejected, wrong key, message, context, length and hash rejected"
