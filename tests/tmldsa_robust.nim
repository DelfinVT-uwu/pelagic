## ML-DSA robustness: hedged and deterministic round trips over random
## messages and contexts; every single-byte change to a signature, and every
## change of key, message or context, must be rejected; malformed lengths must
## return false rather than raise.
import std/random
import ../src/pelagic/mldsa

var rng = initRand(4204)
proc rb(n: int): seq[byte] =
  result = newSeq[byte](n)
  for i in 0 ..< n: result[i] = byte(rng.rand(255))

var signatures, rejections = 0
for prm in [MlDsa44, MlDsa65, MlDsa87]:
  let (pk, sk) = keyGen(prm)
  let (pk2, _) = keyGen(prm)
  doAssert pk.len == prm.publicKeyBytes and sk.len == prm.privateKeyBytes

  for _ in 0 ..< 60:
    let msg = rb(rng.rand(400))
    let ctx = rb(rng.rand(255))
    let sig = sign(prm, sk, msg, ctx)
    doAssert sig.len == prm.signatureBytes
    doAssert verify(prm, pk, msg, sig, ctx)
    doAssert signDerand(prm, sk, msg, ctx) == signDerand(prm, sk, msg, ctx), "deterministic mode must repeat"
    doAssert sig != sign(prm, sk, msg, ctx), "hedged signatures must differ"
    inc signatures

  let msg = rb(100)
  let sig = sign(prm, sk, msg, [byte 7])
  for i in 0 ..< sig.len:
    var bad = sig
    bad[i] = bad[i] xor byte(1 shl rng.rand(7))
    doAssert not verify(prm, pk, msg, bad, [byte 7]), "accepted a signature altered at byte " & $i
    inc rejections
  doAssert not verify(prm, pk2, msg, sig, [byte 7]), "accepted under another key"
  doAssert not verify(prm, pk, rb(100), sig, [byte 7]), "accepted for another message"
  doAssert not verify(prm, pk, msg, sig, [byte 8]), "accepted under another context"
  doAssert not verify(prm, pk, msg, sig), "accepted without the context"
  doAssert not verify(prm, pk, msg, sig[0 ..< sig.high], [byte 7])
  doAssert not verify(prm, pk, msg, sig & @[byte 0], [byte 7])
  doAssert not verify(prm, pk, msg, newSeq[byte](0), [byte 7])
  doAssert not verify(prm, pk[0 ..< pk.high], msg, sig, [byte 7])
  doAssert not verify(prm, pk, msg, sig, newSeq[byte](256))
  doAssertRaises(MlDsaError): discard sign(prm, sk, msg, newSeq[byte](256))
  doAssertRaises(MlDsaError): discard sign(prm, sk[0 ..< sk.high], msg)
  doAssertRaises(MlDsaError): discard keyGenDerand(prm, newSeq[byte](31))

  for hash in PreHash:
    let ps = signPreHash(prm, sk, msg, hash, [byte 1])
    doAssert verifyPreHash(prm, pk, msg, ps, hash, [byte 1])
    doAssert not verify(prm, pk, msg, ps, [byte 1]), "pre-hash and pure signatures must not be interchangeable"
    doAssert not verifyPreHash(prm, pk, msg, sig, hash, [byte 1])
    for other in PreHash:
      if other != hash: doAssert not verifyPreHash(prm, pk, msg, ps, other, [byte 1])

echo "OK: ", signatures, " round trips, ", rejections, " single-byte alterations rejected, wrong key, message, context, length and hash rejected"
