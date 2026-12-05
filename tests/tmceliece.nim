## Classic McEliece against the reference implementation (tests/oracle/mceliece_oracle.c):
## for random seeds and randomness, public key, secret key, ciphertext and shared
## secret must be identical, as must the key a corrupted ciphertext decapsulates
## to. Also malformed input handling. Needs build/<set>_oracle, built by
## tests/oracle/build_mceliece_oracle.sh. Arguments: set names (default: the
## 348864 pair); "all" runs every set with fewer rounds for the large ones.
import std/[strutils, os, osproc, random]
import ../src/pelagic/mceliece

const all = [("mceliece348864", Mce348864), ("mceliece348864f", Mce348864f),
  ("mceliece460896", Mce460896), ("mceliece460896f", Mce460896f),
  ("mceliece6688128", Mce6688128), ("mceliece6688128f", Mce6688128f),
  ("mceliece6960119", Mce6960119), ("mceliece6960119f", Mce6960119f),
  ("mceliece8192128", Mce8192128), ("mceliece8192128f", Mce8192128f)]

proc hex(b: openArray[byte]): string =
  for x in b: result.add x.toHex(2).toLowerAscii

var wanted = commandLineParams()
if wanted.len == 0: wanted = @["mceliece348864", "mceliece348864f"]
if wanted == @["all"]:
  wanted = @[]
  for (n, _) in all: wanted.add n

var rng = initRand(20261204)
var cases = 0

proc chunk(p: McParams, vals: openArray[int], fill: int): seq[byte] =
  ## One encapsulation attempt's bytes: 16-bit values, then fill.
  let size = if p.publicKeyBytes > 0 and p.name.startsWith("mceliece8192128"): 2 * p.t else: 4 * p.t
  result = newSeq[byte](size)
  for i in 0 ..< size div 2:
    let v = if i < vals.len: vals[i] else: fill
    result[2 * i] = byte(v and 255)
    result[2 * i + 1] = byte(v shr 8)
for (name, p) in all:
  if name notin wanted: continue
  let rounds = if p.publicKeyBytes < 300_000: 6 else: 2
  for _ in 0 ..< rounds:
    var seed = newSeq[byte](32)
    for b in seed.mitems: b = byte(rng.rand(255))
    var rnd = newSeq[byte](12 * 4 * 128)
    for b in rnd.mitems: b = byte(rng.rand(255))
    if cases mod 2 == 1:
      var fresh: seq[int]
      for i in 0 ..< 2 * p.t: fresh.add 2000 + i
      var firstTwoEqual = @[5, 5]
      firstTwoEqual.add fresh[0 ..< 2 * p.t - 2]
      var almost: seq[int]
      for i in 0 ..< p.t - 1: almost.add 100 + i
      var crafted = chunk(p, firstTwoEqual, 0)
      crafted.add chunk(p, almost, 0xffff)
      crafted.add chunk(p, [], 0xffff)
      var atN = @[p.n]
      for i in 1 ..< 2 * p.t: atN.add i
      if p.name.startsWith("mceliece8192128"): atN = @[7, 7]
      crafted.add chunk(p, atN, 0)
      var seqIdx: seq[int]
      for i in 0 ..< 2 * p.t: seqIdx.add i + 1
      crafted.add chunk(p, seqIdx, 0)
      for i in 0 ..< crafted.len: rnd[i] = crafted[i]
    let o = execCmdEx("build/" & name & "_oracle", input = hex(seed) & hex(rnd) & "\n")
    doAssert o.exitCode == 0, name & ": oracle failed: " & o.output
    let r = o.output.splitLines
    let (pk, sk) = keyGenDerand(p, seed)
    doAssert hex(pk) == r[0], name & ": public key differs"
    doAssert hex(sk) == r[1], name & ": secret key differs"
    let (ct, ss) = encapsDerand(p, pk, rnd)
    doAssert hex(ct) == r[2], name & ": ciphertext differs"
    doAssert hex(ss) == r[3], name & ": shared secret differs"
    doAssert hex(decaps(p, sk, ct)) == r[4], name & ": decapsulation differs"
    var bad = ct
    bad[0] = bad[0] xor 1
    doAssert hex(decaps(p, sk, bad)) == r[5], name & ": implicit rejection differs"
    doAssert decaps(p, sk, bad) != ss
    inc cases
  let (pk, sk) = keyGenDerand(p, newSeq[byte](32))
  template rejects(body: untyped) =
    var raised = false
    try: discard body
    except McElieceError: raised = true
    doAssert raised, name & ": malformed input was accepted"
  rejects decaps(p, sk, newSeq[byte](p.ciphertextBytes - 1))
  rejects decaps(p, sk[1 .. ^1], newSeq[byte](p.ciphertextBytes))
  rejects encapsDerand(p, pk[1 .. ^1], newSeq[byte](512))
  rejects keyGenDerand(p, newSeq[byte](31))
  if name.startsWith("mceliece6960119"):
    var goodRnd = newSeq[byte](12 * 4 * 128)
    for b in goodRnd.mitems: b = byte(rng.rand(255))
    for bit in (p.n - p.t * p.gfbits) mod 8 ..< 8:
      var padded = pk
      padded[padded.high] = padded[padded.high] or byte(1 shl bit)
      rejects encapsDerand(p, padded, goodRnd)
    for bit in (p.t * p.gfbits) mod 8 ..< 8:
      var ctPadded = newSeq[byte](p.ciphertextBytes)
      ctPadded[^1] = byte(1 shl bit)
      rejects decaps(p, sk, ctPadded)
echo "OK: ", cases, " Classic McEliece cases match the reference implementation"
