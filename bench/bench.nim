## Throughput and latency of pelagic on this machine. Build and run with
##   nim c -r -d:danger --outdir:build bench/bench.nim [filter]
## Bulk primitives report MB/s on 8 KiB inputs, the rest operations per second.
import std/[monotimes, times, strutils, os, math]
import ../src/pelagic/[sha2, keccak, blake2, chacha20poly1305, aes, x25519, ed25519, mlkem, mldsa]

var sc = newSeq[byte](32)
var msg = newSeq[byte](32)
var filter = ""
if paramCount() > 0: filter = paramStr(1)

proc seconds(a, b: MonoTime): float = float((b - a).inNanoseconds) / 1e9

template bulk(name: string, body: untyped) =
  if filter.len == 0 or filter in name:
    const size = 8192
    var data {.inject.} = newSeq[byte](size)
    for i in 0 ..< size: data[i] = byte(i * 7)
    body
    var runs = 0
    let t0 = getMonoTime()
    while seconds(t0, getMonoTime()) < 0.5:
      for _ in 0 ..< 20:
        data[0] = data[0] + 1
        body
        inc runs
    let t = seconds(t0, getMonoTime())
    echo alignLeft(name, 28), formatFloat(float(runs * size) / t / 1e6, ffDecimal, 1), " MB/s"

template ops(name: string, body: untyped) =
  if filter.len == 0 or filter in name:
    body
    var n = 0
    let t0 = getMonoTime()
    while seconds(t0, getMonoTime()) < 0.5:
      sc[0] = sc[0] + 1
      msg[0] = msg[0] + 1
      body
      inc n
    let t = seconds(t0, getMonoTime())
    echo alignLeft(name, 28), formatFloat(float(n) / t, ffDecimal, 1), " ops/s  (", formatFloat(t / float(n) * 1e3, ffDecimal, 3), " ms)"

var sink: byte
template keep(x: untyped) =
  let r = x
  sink = sink xor r[0]

bulk "sha256": keep sha256(data)
bulk "sha512": keep sha512(data)
bulk "sha3-256": keep sha3_256(data)
bulk "shake128": keep shake128(data, 32)
bulk "shake256": keep shake256(data, 32)
bulk "blake2b": keep blake2b(data)
bulk "blake2s": keep blake2s(data)
let key32 = newSeq[byte](32)
let nonce12 = newSeq[byte](12)
bulk "chacha20": keep chacha20Xor(key32, nonce12, data)
bulk "poly1305": keep poly1305(key32, data)
bulk "chacha20-poly1305": keep seal(key32, nonce12, data)
let aesKey = expandKey(key32)
bulk "aes-256-gcm": keep gcmSeal(aesKey, nonce12, data)

ops "x25519": keep x25519Base(sc)
let seed = newSeq[byte](32)
let edPk = ed25519.publicKey(seed)
let edSig = ed25519.sign(seed, msg)
ops "ed25519 sign": keep ed25519.sign(seed, msg)
ops "ed25519 verify": sink = sink xor byte(ed25519.verify(edPk, msg, edSig))

for p in [MlKem512, MlKem768, MlKem1024]:
  let (ek, dk) = p.keyGen()
  let (ct, _) = p.encaps(ek)
  let nm = "ml-kem-" & $(p.k * 256)
  ops nm & " keygen": keep p.keyGen().ek
  ops nm & " encaps": keep p.encaps(ek).ct
  ops nm & " decaps": keep p.decaps(dk, ct)

for p in [MlDsa44, MlDsa65, MlDsa87]:
  let (pk, sk) = p.keyGen()
  var sig = p.signDerand(sk, msg)
  ops p.name & " keygen": keep p.keyGen().publicKey
  ops p.name & " sign": keep p.signDerand(sk, msg)
  ops p.name & " verify": sink = sink xor byte(p.verify(pk, msg, sig))
echo "sink ", sink
