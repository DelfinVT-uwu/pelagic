## X25519MLKEM768: the hybrid key exchange used in TLS 1.3
## (draft-ietf-tls-ecdhe-mlkem), combining ML-KEM-768 and X25519 so that the
## shared secret stays safe unless both are broken.
##
## Layouts, ML-KEM part first in every case:
##   public key     ML-KEM-768 encapsulation key (1184) || X25519 public (32)
##   private key    ML-KEM-768 decapsulation key (2400) || X25519 scalar (32)
##   ciphertext     ML-KEM-768 ciphertext (1088)        || X25519 public (32)
##   shared secret  ML-KEM-768 secret (32)              || X25519 secret (32)
##
## The 64-byte shared secret is meant to go into a key-derivation step, not to
## be used as a key directly.

import ./[mlkem, x25519, entropy, wipe]

const
  HybridPublicBytes* = 1184 + 32
  HybridPrivateBytes* = 2400 + 32
  HybridCiphertextBytes* = 1088 + 32
  HybridSecretBytes* = 64

type HybridError* = object of CatchableError

func checkLen(what: string, got, want: int) =
  if got != want:
    raise newException(HybridError, what & " has length " & $got & ", expected " & $want)

func hybridKeyGenDerand*(d, z, x25519Scalar: openArray[byte]):
    tuple[publicKey, privateKey: seq[byte]] =
  ## Deterministic key generation from a 32-byte `d`, a 32-byte `z` and a
  ## 32-byte X25519 scalar. Use `hybridKeyGen` unless you need reproducible keys.
  checkLen("X25519 scalar", x25519Scalar.len, 32)
  var (ek, dk) = keyGenDerand(MlKem768, d, z)
  result.publicKey = ek & @(x25519Base(x25519Scalar))
  result.privateKey = dk & @x25519Scalar
  wipe(dk)

proc hybridKeyGen*(): tuple[publicKey, privateKey: seq[byte]] =
  var d = randomBytes(32)
  var z = randomBytes(32)
  var scalar = randomBytes(32)
  result = hybridKeyGenDerand(d, z, scalar)
  wipe(d)
  wipe(z)
  wipe(scalar)

func hybridEncapsDerand*(publicKey, m, ephemeralScalar: openArray[byte]):
    tuple[ciphertext, sharedSecret: seq[byte]] =
  ## Deterministic encapsulation from a 32-byte message `m` and a 32-byte
  ## ephemeral X25519 scalar. Use `hybridEncaps` unless you need reproducible output.
  checkLen("public key", publicKey.len, HybridPublicBytes)
  checkLen("ephemeral scalar", ephemeralScalar.len, 32)
  var (ct, mlkemSecret) = encapsDerand(MlKem768, publicKey[0 ..< 1184], m)
  var xSecret = sharedSecret(ephemeralScalar, publicKey[1184 ..< 1216])
  result.ciphertext = ct & @(x25519Base(ephemeralScalar))
  result.sharedSecret = @mlkemSecret & @xSecret
  wipe(mlkemSecret)
  wipe(xSecret)

proc hybridEncaps*(publicKey: openArray[byte]): tuple[ciphertext, sharedSecret: seq[byte]] =
  var m = randomBytes(32)
  var scalar = randomBytes(32)
  result = hybridEncapsDerand(publicKey, m, scalar)
  wipe(m)
  wipe(scalar)

func hybridDecaps*(privateKey, ciphertext: openArray[byte]): seq[byte] =
  ## Raises `X25519Error` if the peer's X25519 share has small order. A
  ## malformed ML-KEM part is handled by ML-KEM's implicit rejection and
  ## yields an unrelated secret, not an error.
  checkLen("private key", privateKey.len, HybridPrivateBytes)
  checkLen("ciphertext", ciphertext.len, HybridCiphertextBytes)
  var mlkemSecret = decaps(MlKem768, privateKey[0 ..< 2400], ciphertext[0 ..< 1088])
  var xSecret = sharedSecret(privateKey[2400 ..< 2432], ciphertext[1088 ..< 1120])
  result = @mlkemSecret & @xSecret
  wipe(mlkemSecret)
  wipe(xSecret)
