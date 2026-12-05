import std/[strutils, random]
import ../src/pelagic/keccak

proc unhex(s: string): seq[byte] =
  if s == "-": return @[]
  for i in countup(0, s.len - 2, 2):
    result.add byte(parseHexInt(s[i .. i + 1]))

proc toHex(b: openArray[byte]): string =
  for x in b: result.add x.toHex(2).toLowerAscii

proc oneShot(name: string, data: seq[byte], outLen: int): seq[byte] =
  case name
  of "sha3_224": @(sha3_224(data))
  of "sha3_256": @(sha3_256(data))
  of "sha3_384": @(sha3_384(data))
  of "sha3_512": @(sha3_512(data))
  of "shake_128": shake128(data, outLen)
  of "shake_256": shake256(data, outLen)
  else: raise newException(ValueError, name)

proc incremental(name: string, data: seq[byte], outLen: int, r: var Rand): seq[byte] =
  ## same hash, but input fed in random chunks and output squeezed in random chunks
  var s =
    case name
    of "sha3_224": initSha3(224)
    of "sha3_256": initSha3(256)
    of "sha3_384": initSha3(384)
    of "sha3_512": initSha3(512)
    of "shake_128": initShake128()
    else: initShake256()
  var i = 0
  while i < data.len:
    let n = min(data.len - i, r.rand(0 .. 200))
    s.absorb(data.toOpenArray(i, i + n - 1))
    i += n
  result = newSeq[byte](outLen)
  var o = 0
  while o < outLen:
    let n = min(outLen - o, r.rand(1 .. 90))
    s.squeeze(result.toOpenArray(o, o + n - 1))
    o += n

var fixed = 0
# well-known answers from the FIPS 202 examples / NIST
doAssert toHex(sha3_256(@[])) == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
doAssert toHex(sha3_256(@[byte 'a'.ord, 'b'.ord, 'c'.ord])) == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
doAssert toHex(shake128(@[], 32)) == "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
doAssert toHex(shake256(@[], 32)) == "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
inc fixed, 4

var rng = initRand(7)
var n = 0
for line in lines("tests/keccak_vectors.txt"):
  let p = line.split(' ')
  let name = p[0]
  let outLen = parseInt(p[1])
  let data = unhex(p[2])
  let want = if p[3] == "-": "" else: p[3]
  doAssert toHex(oneShot(name, data, outLen)) == want, "one-shot mismatch: " & name & " len=" & $data.len
  doAssert toHex(incremental(name, data, outLen, rng)) == want, "incremental mismatch: " & name & " len=" & $data.len
  inc n
echo "OK: ", fixed, " known answers + ", n, " differential vectors (one-shot and chunked)"
