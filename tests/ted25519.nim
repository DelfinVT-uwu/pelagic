## Ed25519 against the RFC 8032 section 7.1 vectors and against Python's
## cryptography package (OpenSSL) on random seeds and messages: public keys and
## signatures must be identical, and bit-flipped signatures and signatures with
## S replaced by S + L must be rejected. Public-key decoding edge cases follow
## RFC 8032 section 5.1.3 (non-canonical y and x = 0 with the sign bit are
## rejected), which OpenSSL does not enforce.
import std/[strutils, random]
import ../src/pelagic/ed25519

proc unhex(s: string): seq[byte] =
  if s == "-": return @[]
  for i in countup(0, s.len - 2, 2):
    result.add byte(parseHexInt(s[i .. i + 1]))

proc hex(b: openArray[byte]): string =
  for x in b: result.add x.toHex(2).toLowerAscii

block rfc8032:
  let seed = unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
  doAssert hex(publicKey(seed)) == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
  doAssert hex(sign(seed, [])) ==
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
  let seed2 = unhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
  doAssert hex(publicKey(seed2)) == "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
  doAssert hex(sign(seed2, [byte 0x72])) ==
    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"

var n, rejected = 0
for line in lines("tests/ed25519_vectors.txt"):
  let p = line.split(' ')
  let seed = unhex(p[0])
  let pk = unhex(p[1])
  let msg = unhex(p[2])
  let sig = unhex(p[3])
  doAssert hex(publicKey(seed)) == p[1], "public key " & line[0 .. 20]
  doAssert hex(sign(seed, msg)) == p[3], "signature " & line[0 .. 20]
  doAssert verify(pk, msg, sig)
  if p.len > 4:
    for bad in p[4].split(','):
      doAssert not verify(pk, msg, unhex(bad)), "accepted a tampered signature"
      inc rejected
  var altered = msg
  altered.add 1
  doAssert not verify(pk, altered, sig)
  var otherKey = pk
  otherKey[0] = otherKey[0] xor 1
  doAssert not verify(otherKey, msg, sig)
  inc n

var edge = 0
for line in lines("tests/ed25519_edge.txt"):
  let f = line.split(' ')
  doAssert verify(unhex(f[0]), unhex(f[1]), unhex(f[2])) == (f[3] == "1"), "key decoding: " & f[0]
  inc edge

doAssert not verify(newSeq[byte](31), [], newSeq[byte](64))
doAssert not verify(newSeq[byte](32), [], newSeq[byte](63))
var offCurve = newSeq[byte](32)
offCurve[0] = 2
doAssert not verify(offCurve, [], sign(newSeq[byte](32), []))
var nonCanonical = newSeq[byte](32)
for i in 0 ..< 32: nonCanonical[i] = 0xff
nonCanonical[0] = 0xee
nonCanonical[31] = 0x7f
doAssert not verify(nonCanonical, [], sign(newSeq[byte](32), []))
doAssertRaises(Ed25519Error): discard sign(newSeq[byte](31), [])
echo "OK: RFC 8032 vectors, ", n, " differential cases against OpenSSL, ", rejected,
     " tampered signatures rejected, ", edge, " public-key decoding edge cases"
