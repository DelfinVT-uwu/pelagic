## X25519 against the RFC 7748 vectors and against Python's cryptography
## package on random scalars and edge-case points (non-canonical u, top bit
## set, small-order points).
import std/strutils
import ../src/pelagic/x25519

proc unhex(s: string): seq[byte] =
  for i in countup(0, s.len - 2, 2):
    result.add byte(parseHexInt(s[i .. i + 1]))

proc hex(b: openArray[byte]): string =
  for x in b: result.add x.toHex(2).toLowerAscii

doAssert hex(x25519(unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                    unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"))) ==
  "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
doAssert hex(x25519(unhex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
                    unhex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"))) ==
  "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"

block iterated:
  var k = unhex("0900000000000000000000000000000000000000000000000000000000000000")
  var u = k
  for i in 1 .. 1000:
    let r = @(x25519(k, u))
    u = k
    k = r
    if i == 1:
      doAssert hex(k) == "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
  doAssert hex(k) == "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"

block diffieHellman:
  let a = unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
  let b = unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
  let pa = x25519Base(a)
  let pb = x25519Base(b)
  doAssert hex(pa) == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
  doAssert hex(pb) == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
  let expected = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
  doAssert hex(sharedSecret(a, pb)) == expected
  doAssert hex(sharedSecret(b, pa)) == expected

var n = 0
var rejected = 0
for line in lines("tests/x25519_vectors.txt"):
  let p = line.split(' ')
  let s = unhex(p[0])
  let u = unhex(p[1])
  doAssert hex(x25519(s, u)) == p[2], "mismatch: " & line[0 .. 30]
  if p[2] == "00".repeat(32):
    doAssertRaises(X25519Error): discard sharedSecret(s, u)
    inc rejected
  inc n

doAssertRaises(X25519Error): discard x25519(newSeq[byte](31), newSeq[byte](32))
echo "OK: RFC 7748 vectors, ", n, " differential cases (", rejected, " small-order points rejected by sharedSecret)"
