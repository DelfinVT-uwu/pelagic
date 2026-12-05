## FrodoKEM-640/976/1344, SHAKE and AES variants, against the official known-answer vectors of
## Microsoft's PQCrypto-LWEKE reference implementation: key generation,
## encapsulation and decapsulation from the exact randomness each vector used
## must reproduce the public key, secret key, ciphertext and shared secret byte
## for byte. Also own round trips and implicit rejection of altered ciphertexts.
import std/[strutils, random]
import ../src/pelagic/[frodokem, keccak]

proc unhex(s: string): seq[byte] =
  for i in countup(0, s.len - 2, 2):
    result.add byte(parseHexInt(s[i .. i + 1]))

proc params(n: string): FrodoParams =
  case n
  of "640": Frodo640
  of "976": Frodo976
  of "1344": Frodo1344
  of "640aes": Frodo640Aes
  of "976aes": Frodo976Aes
  else: Frodo1344Aes

var known = 0
for line in lines("tests/frodo_vectors.txt"):
  let f = line.split(' ')
  let p = params(f[0])
  let (pk, sk) = keyGenDerand(p, unhex(f[1]))
  doAssert pk == unhex(f[2]), p.name & ": public key differs"
  doAssert sk == unhex(f[3]), p.name & ": secret key differs"
  let (ct, ss) = encapsDerand(p, pk, unhex(f[4]))
  doAssert ct == unhex(f[5]), p.name & ": ciphertext differs"
  doAssert ss == unhex(f[6]), p.name & ": shared secret differs"
  doAssert decaps(p, sk, ct) == ss, p.name & ": decapsulation differs"
  doAssert decaps(p, sk, unhex(f[5])) == unhex(f[6])
  inc known

var rng = initRand(976)
var trips, rejected = 0
for p in [Frodo640, Frodo976, Frodo1344, Frodo640Aes, Frodo976Aes, Frodo1344Aes]:
  doAssert p.publicKeyBytes + p.privateKeyBytes + p.ciphertextBytes > 0
  let (pk, sk) = keyGen(p)
  for _ in 0 ..< 2:
    let (ct, ss) = encaps(p, pk)
    doAssert decaps(p, sk, ct) == ss
    inc trips
    # Altering the B', C or salt part must give F(ct' || s) with s the random
    # value stored at the start of the secret key, not F(ct' || k).
    let b = case p.n
      of 640: 9600
      of 976: 15616
      else: 21504
    for region in [0, p.ciphertextBytes div 3, b + 1, p.ciphertextBytes - 1]:
      var bad = ct
      bad[region] = bad[region] xor byte(1 shl rng.rand(7))
      let expected = (if p.name.startsWith("FrodoKEM-640"): shake128(bad & sk[0 ..< p.sharedSecretBytes], p.sharedSecretBytes)
                      else: shake256(bad & sk[0 ..< p.sharedSecretBytes], p.sharedSecretBytes))
      doAssert decaps(p, sk, bad) == expected, p.name & ": rejection secret is not F(ct' || s) after altering byte " & $region
      doAssert expected != ss
      inc rejected
  doAssertRaises(FrodoError): discard encaps(p, pk[0 ..< pk.high])
  doAssertRaises(FrodoError): discard decaps(p, sk, newSeq[byte](10))
  doAssertRaises(FrodoError): discard decaps(p, sk[0 ..< sk.high], newSeq[byte](p.ciphertextBytes))

echo "OK: ", known, " official known-answer vectors (key generation, encapsulation, decapsulation), ",
     trips, " own round trips, ", rejected, " altered ciphertexts rejected implicitly"
