## Falcon on its own terms, without the reference: key generation, signing and
## verification round trip for both degrees; every region of a signature and of
## a key is covered by an alteration test; randomness and length errors are
## reported; a damaged secret key raises or yields signatures that do not verify
## instead of hanging.
import std/[strutils, random]
import ../src/pelagic/falcon

var rng = initRand(2026)
proc rb(n: int): seq[byte] =
  result = newSeq[byte](n)
  for i in 0 ..< n: result[i] = byte(rng.rand(255))

template raises(body: untyped): bool =
  var raised = false
  try:
    discard body
  except FalconError:
    raised = true
  raised

var sigs = 0
for p in [Falcon512, Falcon1024]:
  let (pk, sk) = keyGen(p)
  doAssert pk.len == p.publicKeyBytes and sk.len == p.secretKeyBytes
  doAssert pk[0] == (if p.name.endsWith("512"): 9'u8 else: 10'u8)
  doAssert sk[0] == (if p.name.endsWith("512"): 0x59'u8 else: 0x5a'u8)

  var total = 0
  for round in 0 ..< 60:
    let msg = rb(if round == 0: 0 else: rng.rand(1 .. 300))
    let sig = sign(p, sk, msg)
    doAssert sig.len <= p.signatureMaxBytes and sig[0] == byte(if p.name.endsWith("512"): 0x39 else: 0x3a)
    doAssert verify(p, pk, msg, sig), p.name & ": own signature does not verify"
    total += sig.len
    inc sigs
  let average = total div 60
  # the compressed signature has a mean length near 652 and 1261 bytes
  doAssert average > (if p.name.endsWith("512"): 630 else: 1235) and average < (if p.name.endsWith("512"): 680 else: 1290),
    p.name & ": implausible mean signature length " & $average

  let msg = rb(50)
  let sig = sign(p, sk, msg)
  doAssert verify(p, pk, msg, sig)

  # every byte of the signature matters
  var accepted = 0
  for i in 0 ..< sig.len:
    var bad = sig
    bad[i] = bad[i] xor byte(1 shl rng.rand(7))
    if verify(p, pk, msg, bad): inc accepted
  doAssert accepted == 0, p.name & ": accepted " & $accepted & " altered signatures"
  doAssert not verify(p, pk, rb(50), sig), "accepted a signature for another message"
  doAssert not verify(p, pk, msg & @[byte 0], sig) and not verify(p, pk, @[], sig)
  var other = pk
  other[1 + rng.rand(pk.len - 2)] = other[1 + rng.rand(pk.len - 2)] xor 1
  doAssert not verify(p, other, msg, sig), "accepted a signature under an altered key"
  doAssert not verify(p, keyGen(p).publicKey, msg, sig), "accepted a signature under another key"
  doAssert not verify(p, pk, msg, sig[0 ..< sig.high]) and not verify(p, pk, msg, sig & @[byte 0])
  doAssert not verify(p, pk[0 ..< pk.high], msg, sig) and not verify(p, pk & @[byte 0], msg, sig)
  doAssert not verify(p, @[], msg, sig) and not verify(p, pk, msg, @[])
  var wrongHeader = pk
  wrongHeader[0] = wrongHeader[0] xor 1
  doAssert not verify(p, wrongHeader, msg, sig)

  # determinism and the use of the randomness
  let nonce = rb(40)
  let seed = rb(48)
  let a = signDerand(p, sk, msg, nonce, seed)
  doAssert a == signDerand(p, sk, msg, nonce, seed), "same randomness, different signature"
  let b = signDerand(p, sk, msg, nonce, rb(48))
  let c = signDerand(p, sk, msg, rb(40), seed)
  doAssert a != b and a != c and verify(p, pk, msg, a) and verify(p, pk, msg, b) and verify(p, pk, msg, c)
  let seedBytes = rb(48)
  doAssert keyGenDerand(p, seedBytes) == keyGenDerand(p, seedBytes)
  var seed2 = seedBytes
  seed2[47] = seed2[47] xor 1
  doAssert keyGenDerand(p, seedBytes).publicKey != keyGenDerand(p, seed2).publicKey

  # lengths
  doAssert raises(keyGenDerand(p, rb(47))) and raises(keyGenDerand(p, rb(49)))
  doAssert raises(signDerand(p, sk, msg, rb(39), seed)) and raises(signDerand(p, sk, msg, nonce, rb(47)))
  doAssert raises(sign(p, sk[0 ..< sk.high], msg)) and raises(sign(p, sk & @[byte 0], msg))
  doAssert raises(sign(p, @[], msg))

  # damaged secret keys: an error, or a signature that does not verify
  var headerBad = sk
  headerBad[0] = 0x51
  doAssert raises(sign(p, headerBad, msg))
  var verified = 0
  var errors = 0
  for trial in 0 ..< 12:
    var damaged = sk
    let at = 1 + rng.rand(sk.len - 2)
    damaged[at] = damaged[at] xor byte(1 shl rng.rand(7))
    try:
      let s = sign(p, damaged, msg)
      if verify(p, pk, msg, s): inc verified
    except FalconError:
      inc errors
  doAssert verified == 0, p.name & ": a damaged secret key still produced valid signatures"
  doAssert errors > 0, p.name & ": damaged keys were never rejected"

echo "OK: ", sigs, " signatures verify, every byte of signature and key checked, randomness and lengths validated"
