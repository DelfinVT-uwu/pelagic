## Timing-leak check in the style of dudect (Reparaz, Balasch, Verbauwhede).
## Two classes of inputs are timed in random interleaved order; Welch's t-test
## on the timings (after cropping the slowest tail) flags a dependence of the
## running time on the input class. |t| > 4.5 in all three independent batches
## is treated as a leak.
##
## This is statistical evidence on one machine, not a proof. A pass does not
## show absence of leaks; a fail shows a leak.
import std/[monotimes, times, random, math, algorithm, strutils, os, sequtils]
import ../src/pelagic/[mlkem, x25519, keccak, chacha20poly1305, frodokem, falcon]
import ../src/pelagic/aes as aesgcm
import ../src/pelagic/ed25519 as ed
import ../src/pelagic/mldsa as dsa
import ../src/pelagic/[sha2, hmac]
import ../src/pelagic/hqc as hqclib

type Welch = object
  n: float
  mean, m2: float

proc push(w: var Welch, x: float) =
  w.n += 1
  let d = x - w.mean
  w.mean += d / w.n
  w.m2 += d * (x - w.mean)

proc tStat(a, b: Welch): float =
  let va = a.m2 / (a.n - 1)
  let vb = b.m2 / (b.n - 1)
  (a.mean - b.mean) / sqrt(va / a.n + vb / b.n)

proc selectCopy(dst: var seq[byte], a, b: seq[byte], cls: int) =
  ## dst = a for class 0 and b for class 1, reading both sources either way so
  ## that the memory accesses do not depend on the class.
  let m = byte(cls * 255)
  for i in 0 ..< dst.len: dst[i] = (a[i] and not m) or (b[i] and m)

proc nowNs(): int64 = getMonoTime().ticks

proc batch(measurements: int, op: proc(cls: int)): float =
  var rng = initRand(int64(nowNs() and 0x7fffffff))
  var samples: array[2, seq[float]] = [newSeq[float](), newSeq[float]()]
  for _ in 0 ..< 200: op(rng.rand(1))
  for i in 0 ..< measurements:
    let cls = rng.rand(1)
    let t0 = nowNs()
    op(cls)
    samples[cls].add float(nowNs() - t0)
  var pooled = samples[0] & samples[1]
  pooled.sort
  for pct in [0.5, 0.75, 0.9, 0.99, 1.0]:
    let cut = pooled[min(pooled.high, int(pct * float(pooled.high)))]
    var w: array[2, Welch]
    for c in 0 .. 1:
      for x in samples[c]:
        if x <= cut: w[c].push x
    result = max(result, abs(tStat(w[0], w[1])))

proc run(name: string, measurements: int, op: proc(cls: int)): float =
  ## Three independent batches. A real dependence grows with the number of
  ## samples and shows in every batch; scheduler and frequency noise does not.
  ## The reported value is the smallest of the three, so a leak is only
  ## reported when it is present in all of them.
  result = Inf
  var all: seq[float]
  for _ in 0 ..< 3:
    let t = batch(measurements, op)
    all.add t
    result = min(result, t)
  echo name.alignLeft(46), " |t| = ", result.formatFloat(ffDecimal, 2).align(7),
       (if result > 4.5: "   LEAK" else: "   no leak detected"),
       "   (batches: ", all.mapIt(it.formatFloat(ffDecimal, 1)).join(", "), "; n=", measurements, " each)"

let n = (if paramCount() > 0: parseInt(paramStr(1)) else: 40000)

var secret = newSeq[byte](64)
for i in 0 ..< 64: secret[i] = byte(i)
var guessEarly = secret
guessEarly[0] = guessEarly[0] xor 1              # differs at the first byte
var guessLate = secret
guessLate[63] = guessLate[63] xor 1              # differs at the last byte
var sink = 0
proc leakyEq(a, b: seq[byte]): bool =
  for i in 0 ..< a.len:
    if a[i] != b[i]: return false
  true
let tControl = run("control: early-exit compare (must leak)", n, proc(cls: int) =
  for _ in 0 ..< 50: sink += int(leakyEq(secret, (if cls == 0: guessEarly else: guessLate))))

var failures = 0
for (name, p) in [("ML-KEM-512", MlKem512), ("ML-KEM-768", MlKem768), ("ML-KEM-1024", MlKem1024)]:
  let (ek, dk) = keyGen(p)
  let (ct, _) = encaps(p, ek)
  var bad = ct
  bad[7] = bad[7] xor 1
  var res = 0'u8
  var work1 = ct
  let t = run(name & " decaps: valid vs tampered ct", n, proc(cls: int) =
    selectCopy(work1, ct, bad, cls)
    res = res xor decaps(p, dk, work1)[0])
  if t > 4.5: inc failures
  # second class pair: two different valid ciphertexts (different messages)
  let (ct2, _) = encaps(p, ek)
  var work = ct
  let t2 = run(name & " decaps: two valid ciphertexts", n, proc(cls: int) =
    selectCopy(work, ct, ct2, cls)
    res = res xor decaps(p, dk, work)[0])
  if t2 > 4.5: inc failures

# Both classes use the same buffers, filled inside the timed operation with a
# cost that does not depend on the class. Separate buffers per class would let
# alignment and cache effects look like a data dependence.
var seed32 = newSeq[byte](32)
var zeros32 = newSeq[byte](32)
var msg512 = newSeq[byte](512)
var scalar32 = newSeq[byte](32)
var peer = newSeq[byte](32)
peer[0] = 9
var sink32 = 0'u8

proc fill(b: var seq[byte], cls: int) =
  let v = byte(cls * 255)
  for i in 0 ..< b.len: b[i] = v

let tx = run("X25519 scalar: all zero bits vs all one bits", n div 10, proc(cls: int) =
  fill(scalar32, cls)
  sink32 = sink32 xor x25519(scalar32, peer)[0])
if tx > 4.5: inc failures

let (ek768, _) = keyGen(MlKem768)
# The seed fixes the public matrix seed rho, and sampling A by rejection takes a
# rho-dependent number of SHAKE blocks. A timing difference between two seeds is
# therefore expected and reveals nothing secret; this line is informational and
# does not count as a failure.
let tk = run("ML-KEM-768 keygen (informational, public rho varies)", n div 2, proc(cls: int) =
  fill(seed32, cls)
  sink32 = sink32 xor keyGenDerand(MlKem768, seed32, zeros32).ek[0])
let te = run("ML-KEM-768 encaps: message all zero vs all one", n div 2, proc(cls: int) =
  fill(seed32, cls)
  sink32 = sink32 xor encapsDerand(MlKem768, ek768, seed32).ct[0])
if te > 4.5: inc failures

let th = run("SHA3-256: input all zero vs all one", n, proc(cls: int) =
  fill(msg512, cls)
  sink32 = sink32 xor sha3_256(msg512)[0])
if th > 4.5: inc failures

var aeadKey = newSeq[byte](32)
var aeadMsg = newSeq[byte](256)
let aeadNonce = newSeq[byte](12)
let tc = run("ChaCha20-Poly1305 seal: key and message all zero vs all one", n div 2, proc(cls: int) =
  fill(aeadKey, cls)
  fill(aeadMsg, cls)
  sink32 = sink32 xor seal(aeadKey, aeadNonce, aeadMsg)[0])
if tc > 4.5: inc failures

let ta = run("AES-256-GCM seal: key and message all zero vs all one", n div 40, proc(cls: int) =
  fill(aeadKey, cls)
  fill(aeadMsg, cls)
  sink32 = sink32 xor aesgcm.gcmSeal(aesgcm.expandKey(aeadKey), aeadNonce, aeadMsg)[0])
if ta > 4.5: inc failures

let (hqcPk, hqcSk) = hqclib.keyGen(hqclib.Hqc1)
let (hqcCt, _) = hqclib.encaps(hqclib.Hqc1, hqcPk)
var hqcBad = hqcCt
hqcBad[9] = hqcBad[9] xor 1
var hqcWork = hqcCt
let th1 = run("HQC-1 decaps: valid vs tampered ct", n div 400, proc(cls: int) =
  selectCopy(hqcWork, hqcCt, hqcBad, cls)
  sink32 = sink32 xor hqclib.decaps(hqclib.Hqc1, hqcSk, hqcWork)[0])
if th1 > 4.5: inc failures

let goodSealed = seal(newSeq[byte](32), aeadNonce, newSeq[byte](256))
var tamperedFirst = goodSealed
var tamperedLast = goodSealed
tamperedFirst[256] = tamperedFirst[256] xor 1
tamperedLast[271] = tamperedLast[271] xor 1
var sealedWork = goodSealed
let zeroKey = newSeq[byte](32)
let to = run("ChaCha20-Poly1305 open: tag wrong in first vs last byte", n div 2, proc(cls: int) =
  selectCopy(sealedWork, tamperedFirst, tamperedLast, cls)
  try:
    discard open(zeroKey, aeadNonce, sealedWork)
  except AeadError:
    inc sink32)
if to > 4.5: inc failures

let (frodoPk, frodoSk) = frodokem.keyGen(Frodo640)
let (frodoCt, _) = frodokem.encaps(Frodo640, frodoPk)
var frodoBad = frodoCt
frodoBad[7] = frodoBad[7] xor 1
var frodoWork = frodoCt
let tf = run("FrodoKEM-640 decaps: valid vs tampered ct", n div 20, proc(cls: int) =
  selectCopy(frodoWork, frodoCt, frodoBad, cls)
  sink32 = sink32 xor frodokem.decaps(Frodo640, frodoSk, frodoWork)[0])
if tf > 4.5: inc failures

# Falcon signing loops until a short enough signature is found, so its time is
# random, and the sampler of the reference is not built to be constant time.
# This compares the mean time for two messages with fresh randomness each call:
# it can reveal a gross dependence, not a subtle one.
let (falconPk, falconSk) = falcon.keyGen(Falcon512)
let tFalcon = run("Falcon-512 sign: message all zero vs all one", n div 20, proc(cls: int) =
  fill(msg512, cls)
  sink32 = sink32 xor falcon.sign(Falcon512, falconSk, msg512)[40])
if tFalcon > 4.5: inc failures

let tSha = run("SHA-256: input all zero vs all one", n, proc(cls: int) =
  fill(msg512, cls)
  sink32 = sink32 xor sha256(msg512)[0])
if tSha > 4.5: inc failures

let tHmac = run("HMAC-SHA256: key all zero vs all one", n div 2, proc(cls: int) =
  fill(aeadKey, cls)
  sink32 = sink32 xor hmac(hkSha256, aeadKey, aeadMsg)[0])
if tHmac > 4.5: inc failures

let tEd = run("Ed25519 sign: seed all zero vs all one", n div 10, proc(cls: int) =
  fill(seed32, cls)
  sink32 = sink32 xor ed.sign(seed32, aeadMsg)[0])
if tEd > 4.5: inc failures

let tEdPub = run("Ed25519 public key: seed all zero vs all one", n div 10, proc(cls: int) =
  fill(seed32, cls)
  sink32 = sink32 xor ed.publicKey(seed32)[0])
if tEdPub > 4.5: inc failures

# ML-DSA signing repeats until a candidate passes, and the number of rounds is
# public by design, so only a gross dependence on the message can show here.
let (dsaPk, dsaSk) = dsa.keyGen(MlDsa44)
let tDsa = run("ML-DSA-44 sign: message all zero vs all one", n div 40, proc(cls: int) =
  fill(msg512, cls)
  sink32 = sink32 xor dsa.sign(MlDsa44, dsaSk, msg512, context = [])[0])
if tDsa > 4.5: inc failures

doAssert tControl > 4.5, "the harness failed to detect the deliberate leak; results above are not trustworthy"
echo (if failures == 0: "RESULT: no timing dependence detected (statistical evidence only)" else: "RESULT: " & $failures & " leak(s) detected")
if failures > 0: quit 1
