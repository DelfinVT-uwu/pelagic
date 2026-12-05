## Falcon's FFT and polynomial operations against the reference code (every
## operation, every degree from 2 to 1024, bit for bit), plus two checks that do
## not depend on it: multiplying integer polynomials through the FFT gives the
## exact negacyclic product, and FFT followed by inverse FFT returns the input.
## The reference part needs build/falcon_oracle_9 and is skipped without it.
import std/[osproc, strutils, random, os, math]
import ../src/pelagic/[falcon_fpr, falcon_fft]

func flt(x: uint64): float64 = cast[float64](x)
func bits(f: float64): uint64 = cast[uint64](f)

var rng = initRand(41)

proc randomPoly(logn: int, scale: float64): seq[Fpr] =
  result = newSeq[Fpr](1 shl logn)
  for i in 0 ..< result.len:
    result[i] = bits((float64(rng.rand(-2000000 .. 2000000)) / 1000.0) * scale)

proc hexw(a: seq[Fpr]): string =
  for x in a: result.add x.toHex(16).toLowerAscii

proc words(line: string): seq[Fpr] =
  for i in countup(0, line.len - 16, 16): result.add Fpr(parseHexInt("0x" & line[i ..< i + 16]) )

proc oracle(op: string, logn: int, arrays: varargs[seq[Fpr]]): seq[seq[Fpr]] =
  var cmd = "build/falcon_oracle_9 fp " & op & " " & $logn
  for a in arrays: cmd.add " " & hexw(a)
  let (o, code) = execCmdEx(cmd)
  doAssert code == 0, "oracle failed for " & op
  for line in o.splitLines:
    if line.len > 0: result.add words(line)

# independent checks
for logn in 1 .. 10:
  let n = 1 shl logn
  var a = newSeq[int](n)
  var b = newSeq[int](n)
  for i in 0 ..< n:
    a[i] = rng.rand(-40 .. 40)
    b[i] = rng.rand(-40 .. 40)
  var want = newSeq[int](n)
  for i in 0 ..< n:
    for j in 0 ..< n:
      let k = i + j
      if k < n: want[k] += a[i] * b[j] else: want[k - n] -= a[i] * b[j]
  var fa = newSeq[Fpr](n)
  var fb = newSeq[Fpr](n)
  for i in 0 ..< n:
    fa[i] = fromInt(a[i])
    fb[i] = fromInt(b[i])
  let original = fa
  fft(fa, logn)
  fft(fb, logn)
  var back = fa
  ifft(back, logn)
  for i in 0 ..< n:
    doAssert abs(flt(back[i]) - flt(original[i])) < 1e-9, "inverse FFT does not return the input, logn " & $logn
  polyMulFft(fa, fb, logn)
  ifft(fa, logn)
  for i in 0 ..< n:
    doAssert rint(fa[i]) == int64(want[i]) and abs(flt(fa[i]) - float64(want[i])) < 1e-6,
      "FFT product differs from the exact negacyclic product, logn " & $logn

# reference comparison
if not fileExists("build/falcon_oracle_9"):
  echo "reference comparison skipped: build/falcon_oracle_9 missing"
else:
  var checks = 0
  for logn in 1 .. 10:
    for _ in 0 ..< (if logn >= 9: 2 else: 6):
      let a = randomPoly(logn, 1.0)
      let b = randomPoly(logn, 0.5)
      let c = randomPoly(logn, 2.0)
      let d = randomPoly(logn, 0.25)
      template same(op: string, expected: seq[seq[Fpr]], mine: seq[seq[Fpr]]) =
        doAssert expected == mine, op & " differs from the reference at logn " & $logn
        inc checks
      block:
        var x = a
        fft(x, logn)
        same "fft", oracle("fft", logn, a), @[x]
        var y = a
        ifft(y, logn)
        same "ifft", oracle("ifft", logn, a), @[y]
      block:
        var x = a
        polyMulFft(x, b, logn)
        same "mul", oracle("mul", logn, a, b), @[x]
        var y = a
        polyMulAdjFft(y, b, logn)
        same "muladj", oracle("muladj", logn, a, b), @[y]
        var z = a
        polyDivFft(z, b, logn)
        same "div", oracle("div", logn, a, b), @[z]
        var w = a
        polyMulSelfAdjFft(w, logn)
        same "mulselfadj", oracle("mulselfadj", logn, a), @[w]
        var u = a
        polyMulAutoAdjFft(u, b, logn)
        same "mulautoadj", oracle("mulautoadj", logn, a, b), @[u]
        var v = a
        polyDivAutoAdjFft(v, b, logn)
        same "divautoadj", oracle("divautoadj", logn, a, b), @[v]
      block:
        var d0 = newSeq[Fpr](1 shl logn)
        polyInvNorm2Fft(d0, a, b, logn)
        same "invnorm2", oracle("invnorm2", logn, a, b), @[d0[0 ..< (1 shl logn) div 2]]
        var e = newSeq[Fpr](1 shl logn)
        polyAddMulAdjFft(e, a, b, c, d, logn)
        same "addmuladj", oracle("addmuladj", logn, a, b, c, d), @[e]
      block:
        var g01 = b
        var g11 = c
        polyLdlFft(a, g01, g11, logn)
        same "ldl", oracle("ldl", logn, a, b, c), @[g01, g11]
        var d11 = newSeq[Fpr](1 shl logn)
        var l10 = newSeq[Fpr](1 shl logn)
        polyLdlmvFft(d11, l10, a, b, c, logn)
        same "ldlmv", oracle("ldlmv", logn, a, b, c), @[d11, l10]
      if logn >= 2:
        let hn = 1 shl (logn - 1)
        var f0 = newSeq[Fpr](hn)
        var f1 = newSeq[Fpr](hn)
        polySplitFft(f0, f1, a, logn)
        same "split", oracle("split", logn, a), @[f0, f1]
        var merged = newSeq[Fpr](1 shl logn)
        polyMergeFft(merged, f0, f1, logn)
        same "merge", oracle("merge", logn, f0, f1), @[merged]
  echo "reference comparison: ", checks, " operation results identical"
echo "OK: FFT product equals the exact negacyclic product and the inverse returns the input, degrees 2 to 1024"
