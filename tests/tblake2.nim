## BLAKE2b and BLAKE2s against Python's hashlib on random keys, digest lengths
## and message lengths around every block boundary, fed whole and in random
## pieces, plus the RFC 7693 appendix examples ("abc").
import std/[strutils, random]
import ../src/pelagic/blake2

proc unhex(s: string): seq[byte] =
  if s == "-": return @[]
  for i in countup(0, s.len - 2, 2):
    result.add byte(parseHexInt(s[i .. i + 1]))

proc hex(b: openArray[byte]): string =
  for x in b: result.add x.toHex(2).toLowerAscii

doAssert hex(blake2b(cast[seq[byte]]("abc"))) ==
  "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
doAssert hex(blake2s(cast[seq[byte]]("abc"))) ==
  "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"

var rng = initRand(7693)
var n = 0
for line in lines("tests/blake2_vectors.txt"):
  let p = line.split(' ')
  let outLen = parseInt(p[1])
  let key = unhex(p[2])
  let data = unhex(p[3])
  let b = p[0] == "blake2b"
  let one = if b: blake2b(data, outLen, key) else: blake2s(data, outLen, key)
  doAssert hex(one) == p[4], line[0 .. 40]
  var pieces = 0
  if b:
    var ctx = initBlake2b(outLen, key)
    var i = 0
    while i < data.len:
      let k = min(data.len - i, rng.rand(0 .. 200))
      ctx.update(data[i ..< i + k])
      i += k
    doAssert hex(ctx.finish()) == p[4], "chunked " & line[0 .. 40]
  else:
    var ctx = initBlake2s(outLen, key)
    var i = 0
    while i < data.len:
      let k = min(data.len - i, rng.rand(0 .. 100))
      ctx.update(data[i ..< i + k])
      i += k
    doAssert hex(ctx.finish()) == p[4], "chunked " & line[0 .. 40]
  inc n

doAssertRaises(Blake2Error): discard blake2b([], 0)
doAssertRaises(Blake2Error): discard blake2b([], 65)
doAssertRaises(Blake2Error): discard blake2b([], 32, newSeq[byte](65))
doAssertRaises(Blake2Error): discard blake2s([], 33)
doAssertRaises(Blake2Error): discard blake2s([], 32, newSeq[byte](33))
echo "OK: ", n, " vectors against hashlib (whole and chunked), RFC 7693 examples, parameter checks"
