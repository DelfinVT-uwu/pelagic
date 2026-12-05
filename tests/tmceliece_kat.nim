## The known-answer entry the reference publishes for each Classic McEliece set: the
## entry (seed, public key, secret key, ciphertext, shared secret) is rebuilt
## here from the randomness tests/gen_mceliece_kat_inputs.py derives with the
## NIST AES-256 CTR-DRBG, and its SHA-256 must equal the hash in the reference's
## META.yml. No reference code is run. Decapsulation must recover the secret.
## Arguments: set names to run (default: the two smallest); "all" runs ten.
import std/[strutils, os, monotimes, times]
import ../src/pelagic/[mceliece, sha2]

proc unhex(s: string): seq[byte] =
  for i in countup(0, s.len - 2, 2): result.add byte(parseHexInt(s[i .. i + 1]))

proc upperHex(b: openArray[byte]): string =
  for x in b: result.add x.toHex(2)

const all = [("mceliece348864", Mce348864), ("mceliece348864f", Mce348864f),
  ("mceliece460896", Mce460896), ("mceliece460896f", Mce460896f),
  ("mceliece6688128", Mce6688128), ("mceliece6688128f", Mce6688128f),
  ("mceliece6960119", Mce6960119), ("mceliece6960119f", Mce6960119f),
  ("mceliece8192128", Mce8192128), ("mceliece8192128f", Mce8192128f)]

var wanted: seq[string] = commandLineParams()
if wanted.len == 0: wanted = @["mceliece348864", "mceliece348864f"]
if wanted == @["all"]:
  wanted = @[]
  for (n, _) in all: wanted.add n

var checked = 0
for line in lines("tests/mceliece_kat_inputs.txt"):
  let f = line.splitWhitespace
  if f.len != 5 or f[0] notin wanted: continue
  var p: McParams
  for (n, q) in all:
    if n == f[0]: p = q
  let t0 = getMonoTime()
  let (pk, sk) = keyGenDerand(p, unhex(f[2]))
  let (ct, ss) = encapsDerand(p, pk, unhex(f[3]))
  doAssert decaps(p, sk, ct) == ss, f[0] & ": decapsulation does not recover the secret"
  var entry = "count = 0\n"
  entry.add "seed = " & f[1].toUpperAscii & "\n"
  entry.add "pk = " & upperHex(pk) & "\nsk = " & upperHex(sk) & "\n"
  entry.add "ct = " & upperHex(ct) & "\nss = " & upperHex(ss) & "\n"
  let digest = sha256(entry.toOpenArrayByte(0, entry.high))
  var got = ""
  for b in digest: got.add b.toHex(2).toLowerAscii
  doAssert pk.len == p.publicKeyBytes and sk.len == p.secretKeyBytes and ct.len == p.ciphertextBytes
  doAssert got == f[4], f[0] & ": the entry does not hash to the published value (" & got & ")"
  echo f[0], ": entry hash matches the published hash (", (getMonoTime() - t0).inMilliseconds, " ms)"
  inc checked
doAssert checked == wanted.len, "some sets were not found in the input file"
echo "OK: ", checked, " Classic McEliece known-answer entries hash to the published values"
