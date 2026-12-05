## The known-answer entry the reference publishes for each Falcon degree: the entry
## (seed, message, public key, secret key, signed message) is rebuilt here from
## the randomness tests/gen_falcon_kat_inputs.py derives with the NIST AES-256
## CTR-DRBG, and its SHA-256 must equal the hash in META.yml. No
## reference code is run.
import std/[strutils]
import ../src/pelagic/[falcon, sha2]

proc unhex(s: string): seq[byte] =
  for i in countup(0, s.len - 2, 2): result.add byte(parseHexInt(s[i .. i + 1]))

proc upperHex(b: openArray[byte]): string =
  for x in b: result.add x.toHex(2)

var checked = 0
for line in lines("tests/falcon_kat_inputs.txt"):
  let f = line.splitWhitespace
  if f.len != 7: continue
  let p = if f[0] == "falcon-512": Falcon512 else: Falcon1024
  let logn = if f[0] == "falcon-512": 9 else: 10
  let seed = unhex(f[1])
  let msg = unhex(f[2])
  let (pk, sk) = keyGenDerand(p, unhex(f[3]))
  let sig = signDerand(p, sk, msg, unhex(f[4]), unhex(f[5]))
  # the NIST signed-message layout: length of (header + compressed signature),
  # nonce, message, then the header byte 0x20 + logn and the compressed signature
  let body = sig[41 .. ^1]
  var sm: seq[byte] = @[byte((1 + body.len) shr 8), byte((1 + body.len) and 255)]
  sm.add sig[1 .. 40]
  sm.add msg
  sm.add byte(0x20 + logn)
  sm.add body
  var entry = "count = 0\n"
  entry.add "seed = " & upperHex(seed) & "\nmlen = 33\nmsg = " & upperHex(msg) & "\n"
  entry.add "pk = " & upperHex(pk) & "\nsk = " & upperHex(sk) & "\n"
  entry.add "smlen = " & $sm.len & "\nsm = " & upperHex(sm) & "\n"
  let digest = sha256(entry.toOpenArrayByte(0, entry.high))
  var got = ""
  for b in digest: got.add b.toHex(2).toLowerAscii
  doAssert got == f[6], f[0] & ": the entry does not hash to the published value (" & got & ")"
  inc checked
doAssert checked == 2
echo "OK: the known-answer entries of Falcon-512 and Falcon-1024 hash to the published values"
