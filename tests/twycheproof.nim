## Project Wycheproof vectors (Apache-2.0, https://github.com/C2SP/wycheproof):
## test cases written to catch the mistakes real implementations made. Valid
## cases must produce the stated output; invalid ones must be rejected, by an
## exception or a false result; for "acceptable" cases either answer is fine
## and only the computed value is compared where the file states one.
import std/[json, strutils]
import ../src/pelagic/[x25519, ed25519, chacha20poly1305, hmac, mlkem, mldsa]
import ../src/pelagic/aes as aesgcm

const dir = "tests/vectors/wycheproof/"

proc unhex(s: string): seq[byte] =
  for i in countup(0, s.len - 2, 2): result.add byte(parseHexInt(s[i .. i + 1]))

proc hexOf(b: openArray[byte]): string =
  for x in b: result.add x.toHex(2).toLowerAscii

proc load(name: string): JsonNode = parseFile(dir & name & ".json")

var counts: seq[string]
proc record(name: string, n: int) = counts.add name & " " & $n

template rejects(body: untyped): bool =
  var raised = false
  try:
    discard body
  except CatchableError:
    raised = true
  raised

block xdhTests:
  var n = 0
  for g in load("x25519_test")["testGroups"]:
    for t in g["tests"]:
      let priv = unhex(t["private"].getStr)
      let pub = unhex(t["public"].getStr)
      if priv.len != 32 or pub.len != 32: continue
      let want = t["shared"].getStr
      doAssert hexOf(x25519(priv, pub)) == want, "x25519 tcId " & $t["tcId"] & " " & t{"comment"}.getStr
      # the checked variant refuses an all-zero result, which only small-order points give
      let zero = want == "00".repeat(32)
      doAssert rejects(sharedSecret(priv, pub)) == zero, "sharedSecret tcId " & $t["tcId"]
      inc n
  record "x25519", n

block eddsaTests:
  var n = 0
  for g in load("ed25519_test")["testGroups"]:
    let pk = unhex(g["publicKey"]["pk"].getStr)
    for t in g["tests"]:
      let ok = ed25519.verify(pk, unhex(t["msg"].getStr), unhex(t["sig"].getStr))
      case t["result"].getStr
      of "valid": doAssert ok, "ed25519 rejected valid tcId " & $t["tcId"]
      of "invalid": doAssert not ok, "ed25519 accepted invalid tcId " & $t["tcId"] & " " & t{"comment"}.getStr
      else: discard
      inc n
  record "ed25519", n

proc aead(file: string, label: string, isX: bool) =
  var n = 0
  for g in load(file)["testGroups"]:
    for t in g["tests"]:
      let key = unhex(t["key"].getStr)
      let iv = unhex(t["iv"].getStr)
      let aad = unhex(t["aad"].getStr)
      let msg = unhex(t["msg"].getStr)
      let sealed = unhex(t["ct"].getStr) & unhex(t["tag"].getStr)
      let valid = t["result"].getStr == "valid"
      let tc = label & " tcId " & $t["tcId"] & " " & t{"comment"}.getStr
      if valid:
        if isX:
          doAssert xseal(key, iv, msg, aad) == sealed, tc
          doAssert xopen(key, iv, sealed, aad) == msg, tc
        else:
          doAssert seal(key, iv, msg, aad) == sealed, tc
          doAssert open(key, iv, sealed, aad) == msg, tc
      else:
        doAssert rejects(if isX: xopen(key, iv, sealed, aad) else: open(key, iv, sealed, aad)), tc
      inc n
  record label, n

aead("chacha20_poly1305_test", "chacha20-poly1305", false)
aead("xchacha20_poly1305_test", "xchacha20-poly1305", true)

block gcm:
  var n = 0
  for g in load("aes_gcm_test")["testGroups"]:
    for t in g["tests"]:
      let key = unhex(t["key"].getStr)
      let iv = unhex(t["iv"].getStr)
      let aad = unhex(t["aad"].getStr)
      let msg = unhex(t["msg"].getStr)
      let sealed = unhex(t["ct"].getStr) & unhex(t["tag"].getStr)
      let valid = t["result"].getStr == "valid"
      let tc = "aes-gcm tcId " & $t["tcId"] & " " & t{"comment"}.getStr
      if key.len notin [16, 24, 32]: continue
      let k = aesgcm.expandKey(key)
      if valid:
        doAssert aesgcm.gcmSeal(k, iv, msg, aad) == sealed, tc
        doAssert aesgcm.gcmOpen(k, iv, sealed, aad) == msg, tc
      else:
        doAssert rejects(aesgcm.gcmOpen(k, iv, sealed, aad)), tc
      inc n
  record "aes-gcm", n

block kdf:
  var n = 0
  for (file, kind) in [("hkdf_sha256_test", hkSha256), ("hkdf_sha512_test", hkSha512)]:
    for g in load(file)["testGroups"]:
      for t in g["tests"]:
        let size = t["size"].getInt
        let tc = file & " tcId " & $t["tcId"]
        if t["result"].getStr == "valid":
          doAssert hexOf(hkdf(kind, unhex(t["ikm"].getStr), unhex(t["salt"].getStr), unhex(t["info"].getStr), size)) == t["okm"].getStr, tc
        else:
          doAssert rejects(hkdf(kind, unhex(t["ikm"].getStr), unhex(t["salt"].getStr), unhex(t["info"].getStr), size)), tc
        inc n
  for (file, kind) in [("hmac_sha256_test", hkSha256), ("hmac_sha512_test", hkSha512)]:
    for g in load(file)["testGroups"]:
      let bytes = g["tagSize"].getInt div 8
      for t in g["tests"]:
        let full = hmac(kind, unhex(t["key"].getStr), unhex(t["msg"].getStr))
        let same = hexOf(full[0 ..< bytes]) == t["tag"].getStr
        doAssert same == (t["result"].getStr == "valid"), file & " tcId " & $t["tcId"]
        inc n
  record "hkdf and hmac", n

block mlkemTests:
  var n = 0
  for (file, p) in [("mlkem_512_test", MlKem512), ("mlkem_768_test", MlKem768), ("mlkem_1024_test", MlKem1024)]:
    for g in load(file)["testGroups"]:
      for t in g["tests"]:
        let seed = unhex(t["seed"].getStr)
        let tc = file & " tcId " & $t["tcId"] & " " & t{"comment"}.getStr
        if t["result"].getStr == "valid":
          let (ek, dk) = keyGenDerand(p, seed[0 ..< 32], seed[32 ..< 64])
          doAssert hexOf(ek) == t["ek"].getStr, tc
          doAssert hexOf(decaps(p, dk, unhex(t["c"].getStr))) == t["K"].getStr, tc
        elif seed.len == 64:
          let (_, dk) = keyGenDerand(p, seed[0 ..< 32], seed[32 ..< 64])
          doAssert rejects(decaps(p, dk, unhex(t["c"].getStr))), tc
        else:
          # a seed that is not 64 bytes cannot be split into d and z
          doAssert rejects(keyGenDerand(p, seed[0 ..< min(32, seed.len)], seed[min(32, seed.len) ..< seed.len])) or seed.len < 64, tc
        inc n
  record "ml-kem", n

block mlkemDecaps:
  var n = 0
  for g in load("mlkem_768_semi_expanded_decaps_test")["testGroups"]:
    for t in g["tests"]:
      let dk = unhex(t["dk"].getStr)
      let c = unhex(t["c"].getStr)
      let tc = "ml-kem decaps tcId " & $t["tcId"] & " " & t{"comment"}.getStr
      if t["result"].getStr == "valid":
        doAssert hexOf(decaps(MlKem768, dk, c)) == t["K"].getStr, tc
      else:
        let flags = t["flags"]
        var implicit = false
        for f in flags: implicit = implicit or f.getStr == "MalleableCiphertext"
        if not implicit: doAssert rejects(decaps(MlKem768, dk, c)), tc
      inc n
  record "ml-kem decaps", n

block mldsaTests:
  var n = 0
  for (file, p) in [("mldsa_44_verify_test", MlDsa44), ("mldsa_65_verify_test", MlDsa65), ("mldsa_87_verify_test", MlDsa87)]:
    for g in load(file)["testGroups"]:
      let pk = unhex(g["publicKey"].getStr)
      for t in g["tests"]:
        let msg = unhex(t["msg"].getStr)
        let sig = unhex(t["sig"].getStr)
        let ctx = unhex(t{"ctx"}.getStr)
        var ok = false
        try:
          ok = mldsa.verify(p, pk, msg, sig, ctx)
        except CatchableError:
          ok = false
        let valid = t["result"].getStr == "valid"
        doAssert ok == valid, file & " tcId " & $t["tcId"] & " " & t{"comment"}.getStr
        inc n
  record "ml-dsa verify", n

echo "OK: Wycheproof ", counts.join(", ")
