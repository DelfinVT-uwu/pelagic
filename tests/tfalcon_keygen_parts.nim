## The building blocks of Falcon key generation against the reference code,
## word for word: number theoretic transforms modulo the small primes, the
## binary extended GCD, CRT reconstruction, the intermediate stages of the NTRU
## solver, and the Gaussian sampler. Needs build/falcon_keygen_oracle (see
## tests/oracle/build_falcon_oracle.sh); skipped without it.
import std/[osproc, strutils, random, os]
include ../src/pelagic/falcon_keygen

proc hexw(a: openArray[uint32]): string =
  for x in a: result.add x.toHex(8).toLowerAscii

proc hexb(a: openArray[int8]): string =
  for x in a: result.add byte(x).toHex(2).toLowerAscii

proc words(line: string): seq[uint32] =
  for i in countup(0, line.len - 8, 8): result.add uint32(parseHexInt("0x" & line[i ..< i + 8]))

proc oracle(args: varargs[string]): seq[string] =
  let (o, code) = execCmdEx("build/falcon_keygen_oracle " & args.join(" "))
  doAssert code == 0, "oracle failed: " & args[0]
  o.splitLines

if not fileExists("build/falcon_keygen_oracle"):
  echo "SKIPPED: build/falcon_keygen_oracle not found (tests/oracle/build_falcon_oracle.sh)"
  quit 0

var rng = initRand(515)
var checks = 0

# transforms modulo the small primes
for logn in 1 .. 10:
  for _ in 0 ..< 3:
    let pi = rng.rand(0 .. 30)
    let p = primes[pi].p
    let p0i = modpNinv31(p)
    let n = 1 shl logn
    var a = newSeq[uint32](n)
    for i in 0 ..< n: a[i] = uint32(rng.rand(int(p) - 1))
    let r = oracle("ntt", $logn, $pi, hexw(a))
    var gm = newSeq[uint32](n)
    var igm = newSeq[uint32](n)
    modpMkgm2(gm, igm, logn, primes[pi].g, p, p0i)
    doAssert hexw(gm) == r[0] and hexw(igm) == r[1], "root tables differ, logn " & $logn
    let original = a
    modpNtt2(a, gm, logn, p, p0i)
    doAssert hexw(a) == r[2], "NTT differs, logn " & $logn
    modpIntt2(a, igm, logn, p, p0i)
    doAssert hexw(a) == r[3] and a == original, "inverse NTT differs, logn " & $logn
    inc checks, 3

# binary extended GCD
proc randomOdd(len: int): seq[uint32] =
  result = newSeq[uint32](len)
  for i in 0 ..< len: result[i] = uint32(rng.next() and 0x7FFFFFFF'u64)
  result[0] = result[0] or 1
  result[len - 1] = result[len - 1] and 0x3FFFFFFF'u32     # non-negative

for len in 1 .. 12:
  for _ in 0 ..< 12:
    let x = randomOdd(len)
    let y = randomOdd(len)
    let r = oracle("bezout", $len, hexw(x), hexw(y))
    var u = newSeq[uint32](len)
    var v = newSeq[uint32](len)
    let ok = zintBezout(u, v, x, y, len)
    doAssert (if ok: "1" else: "0") == r[0], "Bezout success differs, len " & $len
    doAssert hexw(u) == r[1] and hexw(v) == r[2], "Bezout coefficients differ, len " & $len
    inc checks

# CRT reconstruction
for xlen in 1 .. 20:
  for norm in 0 .. 1:
    let num = rng.rand(1 .. 4)
    var xx = newSeq[uint32](xlen * num)
    for c in 0 ..< num:
      for i in 0 ..< xlen: xx[c * xlen + i] = uint32(rng.rand(int(primes[i].p) - 1))
    let r = oracle("crt", $xlen, $num, $norm, hexw(xx))
    zintRebuildCrt(xx, 0, xlen, xlen, num, norm == 1)
    doAssert hexw(xx) == r[0], "CRT reconstruction differs, xlen " & $xlen
    inc checks

proc randomSmall(n: int, lim: int): seq[int8] =
  result = newSeq[int8](n)
  for i in 0 ..< n: result[i] = int8(rng.rand(-lim .. lim))

# the tower of fields
for logn in 1 .. 10:
  for depth in 0 .. logn:
    for outNtt in 0 .. 1:
      if logn > 8 and depth mod 3 != 0 and depth != logn: continue
      let f = randomSmall(1 shl logn, 40)
      let g = randomSmall(1 shl logn, 40)
      let r = oracle("makefg", $logn, $depth, $outNtt, hexb(f), hexb(g))
      let mine = makeFg(f, g, logn, depth, outNtt == 1)
      doAssert hexw(mine) == r[0], "make_fg differs, logn " & $logn & " depth " & $depth & " out_ntt " & $outNtt
      inc checks

# the bottom of the tower
for logn in 1 .. 10:
  for _ in 0 ..< (if logn >= 9: 1 else: 4):
    let f = randomSmall(1 shl logn, 30)
    let g = randomSmall(1 shl logn, 30)
    let r = oracle("deepest", $logn, hexb(f), hexb(g))
    let mine = solveNtruDeepest(logn, f, g)
    doAssert (if mine.len > 0: "1" else: "0") == r[0], "deepest success differs, logn " & $logn
    if mine.len > 0: doAssert hexw(mine) == r[1], "deepest solution differs, logn " & $logn
    inc checks

# the solver stages, each fed with the reference's own output of the previous one
proc gaussLike(n: int): seq[int8] =
  result = newSeq[int8](n)
  for i in 0 ..< n:
    var v = 0
    for _ in 0 ..< 4: v += rng.rand(-3 .. 3)
    result[i] = int8(v)

var chains, completed = 0
for logn in 2 .. 9:
  for attempt in 0 ..< (if logn >= 8: 3 else: 8):
    let f = gaussLike(1 shl logn)
    let g = gaussLike(1 shl logn)
    var r = oracle("deepest", $logn, hexb(f), hexb(g))
    if r[0] != "1": continue
    inc chains
    var cur = words(r[1])
    var failed = false
    let lowest = if logn <= 2: 0 else: 2
    for depth in countdown(logn - 1, lowest):
      r = oracle("intermediate", $logn, $depth, hexb(f), hexb(g), hexw(cur))
      let mine = solveNtruIntermediate(logn, f, g, depth, cur)
      doAssert (if mine.len > 0: "1" else: "0") == r[0], "intermediate success differs, logn " & $logn & " depth " & $depth
      inc checks
      if r[0] != "1":
        failed = true
        break
      doAssert hexw(mine) == r[1], "intermediate output differs, logn " & $logn & " depth " & $depth
      cur = words(r[1])
    if failed or logn <= 2:
      if not failed: inc completed
      continue
    r = oracle("depth1", $logn, hexb(f), hexb(g), hexw(cur))
    var mine = solveNtruBinaryDepth1(logn, f, g, cur)
    doAssert (if mine.len > 0: "1" else: "0") == r[0], "depth 1 success differs, logn " & $logn
    inc checks
    if r[0] != "1": continue
    doAssert hexw(mine) == r[1], "depth 1 output differs, logn " & $logn
    cur = words(r[1])
    r = oracle("depth0", $logn, hexb(f), hexb(g), hexw(cur))
    mine = solveNtruBinaryDepth0(logn, f, g, cur)
    doAssert hexw(mine) == r[1], "depth 0 output differs, logn " & $logn
    inc checks
    inc completed

doAssert completed >= 8, "too few complete chains to be meaningful: " & $completed
# the norm acceptance edge: squared norm of (f, g) 16822 and below passes, 16823 does not
proc withNorm(target: int): (seq[int8], seq[int8]) =
  var f = newSeq[int8](512)
  var g = newSeq[int8](512)
  var rest = target
  var i = 0
  while rest > 0:
    var r = 0
    while r < 127 and (r + 1) * (r + 1) <= rest: inc r
    if i mod 2 == 0: f[i div 2] = int8(r) else: g[i div 2] = int8(r)
    rest -= r * r
    inc i
  (f, g)
for (target, ok) in [(16822, true), (16823, false), (16824, false), (100, true)]:
  let (f, g) = withNorm(target)
  doAssert shortEnough(f, g) == ok, "norm " & $target
  inc checks

echo "solver stages: ", chains, " chains started, ", completed, " completed all stages"
echo "OK: ", checks, " building blocks identical to the reference"
