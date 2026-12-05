## Argon2d, Argon2i and Argon2id against the RFC 9106 test vector for Argon2id
## and against two independent implementations (the reference argon2 program
## and Python's cryptography package) over random passwords, salts, lanes,
## memory sizes (including ones not a multiple of 4 * lanes), time costs and
## tag lengths on both sides of the 64-byte hash boundary.
import std/strutils
import ../src/pelagic/argon2

proc unhex(s: string): seq[byte] =
  if s == "-": return @[]
  for i in countup(0, s.len - 2, 2):
    result.add byte(parseHexInt(s[i .. i + 1]))

proc hex(b: openArray[byte]): string =
  for x in b: result.add x.toHex(2).toLowerAscii

proc filled(b: byte, n: int): seq[byte] =
  result = newSeq[byte](n)
  for i in 0 ..< n: result[i] = b

doAssert hex(argon2(argon2id, filled(1, 32), filled(2, 16), 32, 3, 32, 4, filled(3, 8), filled(4, 12))) ==
  "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"

var n = 0
for line in lines("tests/argon2_vectors.txt"):
  let p = line.split(' ')
  let kind = case p[0]
    of "argon2d": argon2d
    of "argon2i": argon2i
    else: argon2id
  let got = argon2(kind, unhex(p[5]), unhex(p[6]), parseInt(p[4]), parseInt(p[1]), parseInt(p[2]),
                   parseInt(p[3]), unhex(p[7]), unhex(p[8]))
  doAssert hex(got) == p[9], line[0 .. 50]
  inc n

doAssertRaises(Argon2Error): discard argon2(argon2id, [byte 1], newSeq[byte](7))
doAssertRaises(Argon2Error): discard argon2(argon2id, [byte 1], newSeq[byte](16), memoryKiB = 7)
doAssertRaises(Argon2Error): discard argon2(argon2id, [byte 1], newSeq[byte](16), timeCost = 0)
doAssertRaises(Argon2Error): discard argon2(argon2id, [byte 1], newSeq[byte](16), tagLen = 3)
doAssertRaises(Argon2Error): discard argon2(argon2id, [byte 1], newSeq[byte](16), memoryKiB = 8, lanes = 2)
echo "OK: RFC 9106 vector and ", n, " differential cases against the reference program and OpenSSL, parameter checks"
