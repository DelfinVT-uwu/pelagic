## SHA-224/256/384/512, SHA-512/224, SHA-512/256, HMAC and HKDF against Python hashlib, hmac and
## cryptography (independent implementations), plus the RFC 5869 test case 1.
import std/[strutils, random, sequtils]
import ../src/pelagic/[sha2, hmac]

proc unhex(s: string): seq[byte] =
  if s == "-": return @[]
  for i in countup(0, s.len - 2, 2):
    result.add byte(parseHexInt(s[i .. i + 1]))

proc hex(b: openArray[byte]): string =
  for x in b: result.add x.toHex(2).toLowerAscii

doAssert hex(sha256(unhex("-"))) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
doAssert hex(sha512(@[byte 97, 98, 99])) ==
  "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"

block rfc5869TestCase1:
  let ikm = newSeq[byte](22).mapIt(0x0b'u8)
  var salt, info: seq[byte]
  for i in 0'u8 .. 12'u8: salt.add i
  for i in 0xf0'u8 .. 0xf9'u8: info.add i
  doAssert hex(hkdf(hkSha256, ikm, salt, info, 42)) ==
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"

var rng = initRand(5)
var n = 0
for line in lines("tests/sha2_vectors.txt"):
  let p = line.split(' ')
  case p[0]
  of "sha224", "sha384", "sha512_224", "sha512_256":
    let data = unhex(p[1])
    let got = case p[0]
      of "sha224": hex(sha224(data))
      of "sha384": hex(sha384(data))
      of "sha512_224": hex(sha512_224(data))
      else: hex(sha512_256(data))
    doAssert got == p[2], line[0 .. 40]
  of "sha256", "sha512":
    let data = unhex(p[1])
    let one = if p[0] == "sha256": hex(sha256(data)) else: hex(sha512(data))
    doAssert one == p[2], line[0 .. 40]
    # same input fed in random pieces
    var parts: seq[seq[byte]]
    var i = 0
    while i < data.len:
      let k = min(data.len - i, rng.rand(0 .. 150))
      parts.add data[i ..< i + k]
      i += k
    if p[0] == "sha256":
      var c = initSha256()
      for x in parts: c.update(x)
      doAssert hex(c.finish()) == p[2], "chunked sha256"
    else:
      var c = initSha512()
      for x in parts: c.update(x)
      doAssert hex(c.finish()) == p[2], "chunked sha512"
  of "hmac256":
    doAssert hex(hmac(hkSha256, unhex(p[1]), unhex(p[2]))) == p[3]
  of "hmac512":
    doAssert hex(hmac(hkSha512, unhex(p[1]), unhex(p[2]))) == p[3]
  of "hkdf256":
    doAssert hex(hkdf(hkSha256, unhex(p[1]), unhex(p[2]), unhex(p[3]), parseInt(p[4]))) == p[5]
  of "hkdf512":
    doAssert hex(hkdf(hkSha512, unhex(p[1]), unhex(p[2]), unhex(p[3]), parseInt(p[4]))) == p[5]
  else: doAssert false, p[0]
  inc n

doAssertRaises(ValueError): discard hkdf(hkSha256, @[byte 1], @[], @[], 255 * 32 + 1)
echo "OK: ", n, " vectors against hashlib, hmac and cryptography, plus RFC 5869 case 1"
