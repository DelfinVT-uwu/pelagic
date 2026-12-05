## Malformed keys, ciphertexts and signatures: random bytes, wrong lengths and
## valid inputs with a few bytes changed. A rejection (false or an exception
## derived from CatchableError) is correct; any crash or Defect fails the test.
## A signature or ciphertext changed in place must never verify.
import std/random
import ../src/pelagic/[mlkem, mldsa, slhdsa, falcon, hqc, frodokem, hybrid, ed25519, x25519, aes, chacha20poly1305]

var rng = initRand(20261205)
const rounds = 300

proc junk(n: int): seq[byte] =
  result = newSeq[byte](n)
  for i in 0 ..< n: result[i] = byte(rng.rand(255))

proc lengthNear(n: int): int =
  case rng.rand(4)
  of 0: 0
  of 1: max(0, n - 1 - rng.rand(8))
  of 2: n + 1 + rng.rand(8)
  of 3: rng.rand(2 * n)
  else: n

proc flipped(b: seq[byte]): seq[byte] =
  result = b
  for _ in 0 .. rng.rand(2):
    result[rng.rand(result.high)] = result[rng.rand(result.high)] xor byte(1 shl rng.rand(7))
  if result == b: result[0] = result[0] xor 1

var checks = 0

template rejects(body: untyped) =
  inc checks
  try:
    body
  except CatchableError:
    discard

for p in [MlKem512, MlKem768, MlKem1024]:
  let (ek, dk) = keyGen(p)
  let (ct, _) = encaps(p, ek)
  for _ in 0 ..< rounds:
    rejects: discard encaps(p, junk(lengthNear(ek.len)))
    rejects: discard encaps(p, flipped(ek))
    rejects: discard decaps(p, dk, junk(lengthNear(ct.len)))
    rejects: discard decaps(p, junk(lengthNear(dk.len)), ct)
    rejects: discard decaps(p, flipped(dk), ct)

for p in [MlDsa44, MlDsa65, MlDsa87]:
  let (pk, sk) = mldsa.keyGen(p)
  let msg = junk(40)
  let sig = mldsa.sign(p, sk, msg, context = [])
  for _ in 0 ..< rounds:
    rejects: doAssert not mldsa.verify(p, pk, msg, flipped(sig))
    rejects: doAssert not mldsa.verify(p, pk, msg, junk(lengthNear(sig.len)))
    rejects: doAssert not mldsa.verify(p, junk(lengthNear(pk.len)), msg, sig)
    rejects: doAssert not mldsa.verify(p, flipped(pk), msg, sig)
    rejects: discard mldsa.sign(p, junk(lengthNear(sk.len)), msg, context = [])

block:
  let p = SlhDsaSha2_128f
  let (pk, sk) = slhdsa.keyGen(p)
  let msg = junk(40)
  let sig = slhdsa.sign(p, sk, msg, context = [])
  for _ in 0 ..< 40:
    rejects: doAssert not slhdsa.verify(p, pk, msg, flipped(sig))
    rejects: doAssert not slhdsa.verify(p, pk, msg, junk(lengthNear(sig.len)))
    rejects: doAssert not slhdsa.verify(p, junk(lengthNear(pk.len)), msg, sig)

for p in [Falcon512, Falcon1024]:
  let (pk, sk) = falcon.keyGen(p)
  let msg = junk(40)
  let sig = falcon.sign(p, sk, msg)
  for _ in 0 ..< rounds:
    rejects: doAssert not falcon.verify(p, pk, msg, flipped(sig))
    rejects: doAssert not falcon.verify(p, pk, msg, junk(lengthNear(sig.len)))
    rejects: doAssert not falcon.verify(p, junk(lengthNear(pk.len)), msg, sig)
    rejects: discard falcon.sign(p, junk(lengthNear(sk.len)), msg)

for p in [Hqc1, Hqc3, Hqc5]:
  let (pk, sk) = hqc.keyGen(p)
  let (ct, _) = hqc.encaps(p, pk)
  for _ in 0 ..< 30:
    rejects: discard hqc.encaps(p, junk(lengthNear(pk.len)))
    rejects: discard hqc.decaps(p, sk, junk(lengthNear(ct.len)))
    rejects: discard hqc.decaps(p, junk(lengthNear(sk.len)), ct)

block:
  let p = Frodo640
  let (pk, sk) = frodokem.keyGen(p)
  let (ct, _) = frodokem.encaps(p, pk)
  for _ in 0 ..< 30:
    rejects: discard frodokem.encaps(p, junk(lengthNear(pk.len)))
    rejects: discard frodokem.decaps(p, sk, junk(lengthNear(ct.len)))
    rejects: discard frodokem.decaps(p, junk(lengthNear(sk.len)), ct)

block:
  let (pub, priv) = hybridKeyGen()
  let (ct, _) = hybridEncaps(pub)
  for _ in 0 ..< rounds:
    rejects: discard hybridEncaps(junk(lengthNear(pub.len)))
    rejects: discard hybridEncaps(flipped(pub))
    rejects: discard hybridDecaps(priv, junk(lengthNear(ct.len)))
    rejects: discard hybridDecaps(junk(lengthNear(priv.len)), ct)

block:
  let seed = junk(32)
  let pk = ed25519.publicKey(seed)
  let msg = junk(40)
  let sig = ed25519.sign(seed, msg)
  for _ in 0 ..< rounds * 3:
    rejects: doAssert not ed25519.verify(pk, msg, flipped(@sig))
    rejects: discard ed25519.verify(junk(lengthNear(32)), msg, sig)
    rejects: discard ed25519.verify(pk, msg, junk(lengthNear(64)))
    rejects: discard x25519.x25519(junk(lengthNear(32)), junk(lengthNear(32)))

block:
  let key = expandKey(junk(32))
  let nonce = junk(12)
  let aad = junk(7)
  let sealed = gcmSeal(key, nonce, junk(100), aad)
  let ckey = junk(32)
  let csealed = seal(ckey, nonce, junk(100), junk(7))
  let xnonce = junk(24)
  let xsealed = xseal(ckey, xnonce, junk(100), junk(7))
  for _ in 0 ..< rounds * 3:
    inc checks
    try:
      discard gcmOpen(key, nonce, flipped(sealed), aad)
      doAssert false, "tampered GCM message accepted"
    except AeadError:
      discard
    rejects: discard gcmOpen(key, nonce, junk(lengthNear(sealed.len)), junk(7))
    rejects: discard gcmOpen(key, junk(lengthNear(12)), sealed, junk(7))
    rejects: discard open(ckey, nonce, junk(lengthNear(csealed.len)))
    rejects: discard xopen(ckey, xnonce, junk(lengthNear(xsealed.len)))
    rejects: discard open(junk(lengthNear(32)), nonce, csealed)

echo "OK: ", checks, " malformed inputs rejected or handled without a crash"
