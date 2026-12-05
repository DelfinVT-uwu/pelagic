## ChaCha20-Poly1305, XChaCha20-Poly1305 and Poly1305 against the RFC 8439
## test vectors and against OpenSSL (via Python cryptography) and a second independent implementation
## (via PyNaCl) on random inputs. Tampering with the tag, ciphertext, additional
## data or nonce must fail authentication.
import std/[strutils, random]
import ../src/pelagic/chacha20poly1305

proc unhex(s: string): seq[byte] =
  if s == "-": return @[]
  for i in countup(0, s.len - 2, 2):
    result.add byte(parseHexInt(s[i .. i + 1]))

proc hex(b: openArray[byte]): string =
  for x in b: result.add x.toHex(2).toLowerAscii

block rfc8439Poly1305:
  let key = unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
  let msg = cast[seq[byte]]("Cryptographic Forum Research Group")
  doAssert hex(poly1305(key, msg)) == "a8061dc1305136c6c22b8baf0c0127a9"

block rfc8439ChaCha20:
  # Section 2.4.2: encryption of the "Ladies and Gentlemen" text, counter 1.
  let key = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
  let nonce = unhex("000000000000004a00000000")
  let pt = cast[seq[byte]]("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
  doAssert hex(chacha20Xor(key, nonce, pt, 1)) ==
    "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d"

var rng = initRand(8439)
var n = 0
for line in lines("tests/aead_vectors.txt"):
  let p = line.split(' ')
  case p[0]
  of "aead", "xaead":
    let key = unhex(p[1])
    let nonce = unhex(p[2])
    let aad = unhex(p[3])
    let pt = unhex(p[4])
    let want = unhex(p[5])
    let x = p[0] == "xaead"
    let sealed = if x: xseal(key, nonce, pt, aad) else: seal(key, nonce, pt, aad)
    doAssert sealed == want, line[0 .. 40]
    doAssert (if x: xopen(key, nonce, sealed, aad) else: open(key, nonce, sealed, aad)) == pt
    for _ in 0 ..< 3:
      var t = sealed
      let at = rng.rand(t.high)
      t[at] = t[at] xor byte(1 shl rng.rand(7))
      doAssertRaises(AeadError):
        discard (if x: xopen(key, nonce, t, aad) else: open(key, nonce, t, aad))
    if aad.len > 0:
      var a2 = aad
      a2[0] = a2[0] xor 1
      doAssertRaises(AeadError):
        discard (if x: xopen(key, nonce, sealed, a2) else: open(key, nonce, sealed, a2))
    var n2 = nonce
    n2[0] = n2[0] xor 1
    doAssertRaises(AeadError):
      discard (if x: xopen(key, n2, sealed, aad) else: open(key, n2, sealed, aad))
  of "poly":
    doAssert hex(poly1305(unhex(p[1]), unhex(p[2]))) == p[3], line[0 .. 40]
  else: doAssert false
  inc n

doAssertRaises(AeadError): discard open(newSeq[byte](32), newSeq[byte](12), newSeq[byte](15))
doAssertRaises(AeadError): discard seal(newSeq[byte](31), newSeq[byte](12), [])
echo "OK: RFC 8439 vectors and ", n, " differential cases against two independent implementations, with tamper checks"
