## The acceptance bound of Falcon verification, exactly at its edge, and the
## codecs' limits. Uses an identity public key (h = 1), so that s1 = c - s2 and
## the squared norm can be set to any value.
include ../src/pelagic/falcon

proc centered(v: int): uint32 = uint32((v + int(q)) mod int(q))

for p in [Falcon512, Falcon1024]:
  let n = p.degree
  var h = newSeq[uint32](n)
  h[0] = 1
  # squares summing to exactly `target`: greedy with the largest root first
  proc point(target: uint64): seq[uint32] =
    result = newSeq[uint32](n)
    var rest = target
    var i = 0
    while rest > 0:
      var r = 0'u64
      while r < 6144 and (r + 1) * (r + 1) <= rest: inc r
      result[i] = centered(int(r))
      rest -= r * r
      inc i
      doAssert i <= n
  let zeroS2 = newSeq[int32](n)
  doAssert verifyRaw(p, point(p.bound), zeroS2, h), p.name & ": rejected a vector exactly at the bound"
  doAssert not verifyRaw(p, point(p.bound + 1), zeroS2, h), p.name & ": accepted a vector just above the bound"
  doAssert verifyRaw(p, point(p.bound - 1), zeroS2, h)
  # the norm counts s2 as well as s1
  var s2 = newSeq[int32](n)
  s2[0] = 100
  var c = point(p.bound - 100 * 100)
  # with s2 = 100x^0 and h = 1, s1 = c - s2: choose c so that s1 equals the point
  c[0] = uint32((int(c[0]) + 100) mod int(q))
  doAssert verifyRaw(p, c, s2, h), p.name & ": the norm of s2 is not counted exactly"
  c[n - 1] = uint32((int(c[n - 1]) + 2) mod int(q))    # at least 1 more: just above the bound
  doAssert not verifyRaw(p, c, s2, h), p.name & ": accepted s2 pushing the norm over the bound"

# codecs: limits of the compressed form
var big = newSeq[int16](512)
big[0] = 2047
doAssert compEncode(big).len > 0 and decodeSignature(Falcon512, compEncode(big)) == (block:
  var e = newSeq[int32](512)
  e[0] = 2047
  e)
big[0] = 2048
doAssert compEncode(big).len == 0, "accepted a coefficient above 2047"
big[0] = -2048
doAssert compEncode(big).len == 0, "accepted a coefficient below -2047"
big[0] = -2047
doAssert compEncode(big).len > 0
var minusZero = compEncode(newSeq[int16](512))
minusZero[0] = minusZero[0] or 0x80      # sign bit with a zero magnitude
doAssert decodeSignature(Falcon512, minusZero).len == 0, "accepted a negative zero"
echo "OK: the norm bound is exact for both degrees; the compressed form rejects out-of-range values and negative zero"

# public key: a coefficient equal to q is out of range, q - 1 is not
for p in [Falcon512, Falcon1024]:
  var h = newSeq[uint32](p.degree)
  for (coef, ok) in [(q - 1, true), (q, false), (0x3fff'u32, false)]:
    h[p.degree - 1] = coef
    var pk = @[byte p.logn] & modqEncode(h)
    doAssert (decodePublicKey(p, pk).len > 0) == ok, p.name & ": public key coefficient " & $coef

# compressed signature: magnitude 2047 is accepted, 2048 is not (built by hand)
proc bitsToBytes(bits: seq[int]): seq[byte] =
  result = newSeq[byte]((bits.len + 7) div 8)
  for i, b in bits:
    if b == 1: result[i div 8] = result[i div 8] or byte(128 shr (i mod 8))
proc magnitudeBits(m: int, negative: bool): seq[int] =
  result.add (if negative: 1 else: 0)
  for k in countdown(6, 0): result.add (m shr k) and 1
  for _ in 0 ..< (m shr 7): result.add 0
  result.add 1
for (m, ok) in [(2047, true), (2048, false), (2049, false)]:
  var bits = magnitudeBits(m, false)
  for _ in 1 ..< 512:
    bits.add magnitudeBits(1, true)
  let decoded = decodeSignature(Falcon512, bitsToBytes(bits))
  doAssert (decoded.len > 0) == ok, "signature magnitude " & $m
  if ok: doAssert decoded[0] == int32(m)

# centering: a difference of exactly (q - 1) / 2 stays positive and is counted
# as such, so the bound for Falcon-1024 still allows it at the edge
block:
  let p = Falcon1024
  let n = p.degree
  var h = newSeq[uint32](n)
  h[0] = 1
  let half = int(q) div 2
  var c = newSeq[uint32](n)
  c[0] = uint32(half)
  var rest = p.bound - uint64(half * half)
  var i = 1
  while rest > 0:
    var r = 0'u64
    while r < 6144 and (r + 1) * (r + 1) <= rest: inc r
    c[i] = centered(int(r))
    rest -= r * r
    inc i
  doAssert verifyRaw(p, c, newSeq[int32](n), h), "rejected a vector with the largest centered coefficient at the bound"

# secret key coefficients: the most negative value of each width is forbidden
for (bits, sample) in [(8, 0x80'u8), (7, 0x80'u8), (6, 0x80'u8), (5, 0x80'u8)]:
  var x = newSeq[int8](8)
  var data = newSeq[byte]((8 * bits + 7) div 8)
  data[0] = sample shr (8 - bits) shl (8 - bits)    # first coefficient 100...0
  var pos = 0
  doAssert not trimI8Decode(x, bits, data, pos), "accepted the most negative " & $bits & "-bit value"
  data[0] = ((sample shr (8 - bits)) + 1) shl (8 - bits)
  pos = 0
  doAssert trimI8Decode(x, bits, data, pos), "rejected a valid " & $bits & "-bit value"
echo "OK: decoder edges of the public key, signature and secret key are enforced"
