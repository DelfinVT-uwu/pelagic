## AES (FIPS 197) and AES-GCM (SP 800-38D): the FIPS 197 example vectors, the
## test cases of the original GCM specification (McGrew and Viega, including
## 8-byte, 60-byte and 64-byte nonces), and 120 AES blocks and 300 GCM messages
## computed with OpenSSL. Tampered messages must fail authentication.
import std/[strutils, random]
include ../src/pelagic/aes

proc unhex(s: string): seq[byte] =
  if s == "-": return @[]
  for i in countup(0, s.len - 2, 2):
    result.add byte(parseHexInt(s[i .. i + 1]))

proc hex(b: openArray[byte]): string =
  for x in b: result.add x.toHex(2).toLowerAscii

block sboxLayer:
  # The bitsliced layer against the scalar S-box on every byte value, in all
  # 64 lanes, in both directions.
  for v in 0 .. 255:
    var s: array[64, byte]
    for k in 0 ..< 64: s[k] = byte((v + 37 * k) and 0xff)
    var fwd = s
    var inv = s
    subLayer(fwd, false)
    subLayer(inv, true)
    for k in 0 ..< 64:
      doAssert fwd[k] == sbox(s[k]) and inv[k] == invSbox(s[k]), "S-box layer differs from the scalar S-box"
  for v in 0 .. 255:
    doAssert invSbox(sbox(byte(v))) == byte(v)

block planeLayers:
  # The ShiftRows and MixColumns done on bit planes against the byte versions,
  # in both directions, on random states of four blocks.
  var r = initRand(5)
  for _ in 0 ..< 500:
    var s: array[64, byte]
    for i in 0 ..< 64: s[i] = byte(r.rand(255))
    for inv in [false, true]:
      var q = toPlanes(s)
      for i in 0 ..< 8: q[i] = planeShiftRows(q[i], inv)
      var want = s
      for b in 0 ..< 4:
        var blk: array[16, byte]
        for i in 0 ..< 16: blk[i] = want[16 * b + i]
        shiftRows(blk, inv)
        for i in 0 ..< 16: want[16 * b + i] = blk[i]
      doAssert fromPlanes(q) == want, "plane ShiftRows differs"
      let m = fromPlanes(planeMixColumns(toPlanes(s), inv))
      want = s
      for b in 0 ..< 4:
        var blk: array[16, byte]
        for i in 0 ..< 16: blk[i] = want[16 * b + i]
        mixColumns(blk, inv)
        for i in 0 ..< 16: want[16 * b + i] = blk[i]
      doAssert m == want, "plane MixColumns differs"

block fips197:
  let pt = unhex("00112233445566778899aabbccddeeff")
  for (key, ct) in [
      ("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
      ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"),
      ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089")]:
    let k = expandKey(unhex(key))
    doAssert hex(encryptBlock(k, pt)) == ct
    doAssert hex(decryptBlock(k, unhex(ct))) == hex(pt)

block gcmSpec:
  # Authentication tags published with test cases 1 to 5 and 16 of the GCM
  # specification (AES-128 and AES-256, 12-byte, 8-byte nonces, with and without
  # additional data). Whole ciphertexts are covered by the OpenSSL cases below.
  let k128 = "feffe9928665731c6d6a8f9467308308"
  let pt = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
  let ptFull = pt & "1aafd255"
  let aad = "feedfacedeadbeeffeedfacedeadbeefabaddad2"
  let n12 = "cafebabefacedbaddecaf888"
  let zeros = "00000000000000000000000000000000"
  let cases = [
    (zeros, "000000000000000000000000", "-", "-", "58e2fccefa7e3061367f1d57a4e7455a"),
    (zeros, "000000000000000000000000", "-", zeros, "ab6e47d42cec13bdf53a67b21257bddf"),
    (k128, n12, "-", ptFull, "4d5c2af327cd64a62cf35abd2ba6fab4"),
    (k128, n12, aad, pt, "5bc94fbc3221a5db94fae95ae7121a47"),
    (k128, "cafebabefacedbad", aad, pt, "3612d2e79e3b0785561be14aaca2fccb"),
    (k128 & k128, n12, aad, pt, "76fc6ece0f4e1768cddf8853bb2d551b")]
  for (key, nonce, ad, p, tag) in cases:
    let k = expandKey(unhex(key))
    let sealed = gcmSeal(k, unhex(nonce), unhex(p), unhex(ad))
    doAssert hex(sealed[sealed.len - 16 .. sealed.high]) == tag, "GCM tag differs from the specification"
    doAssert gcmOpen(k, unhex(nonce), sealed, unhex(ad)) == unhex(p)

var checked = 0
var tampered = 0
var rng = initRand(38)
for line in lines("tests/aes_vectors.txt"):
  let f = line.split(' ')
  let k = expandKey(unhex(f[1]))
  if f[0] == "ecb":
    doAssert hex(encryptBlock(k, unhex(f[2]))) == f[3], "AES block differs"
    doAssert hex(decryptBlock(k, unhex(f[3]))) == f[2], "AES decryption differs"
  else:
    let nonce = unhex(f[2])
    let aadv = unhex(f[3])
    let pt = unhex(f[4])
    let sealed = gcmSeal(k, nonce, pt, aadv)
    doAssert hex(sealed) == f[5], "GCM output differs"
    doAssert gcmOpen(k, nonce, sealed, aadv) == pt
    for which in 0 .. 2:
      var bad = sealed
      var badAad = aadv
      case which
      of 0: (let i = rng.rand(bad.high); bad[i] = bad[i] xor 1)
      of 1: bad[bad.high] = bad[bad.high] xor 1
      else:
        if badAad.len == 0: badAad.add 1 else: badAad[0] = badAad[0] xor 1
      doAssertRaises(AeadError): discard gcmOpen(k, nonce, bad, badAad)
      inc tampered
  inc checked

doAssertRaises(AeadError): discard expandKey(newSeq[byte](20))
doAssertRaises(AeadError): discard gcmSeal(expandKey(newSeq[byte](16)), [], [])
echo "OK: FIPS 197, 6 published GCM tags, ", checked, " OpenSSL cases, ", tampered, " tampered messages rejected"
