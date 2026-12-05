"""Edge cases for Ed25519 public-key decoding, with results as RFC 8032
section 5.1.3 requires (not as OpenSSL behaves: OpenSSL accepts the two
non-canonical forms below). For each seed the signature is (R, a mod L) where
R = [a]B, which satisfies the verification equation for the identity public
key whatever the message, so only the key decoding decides the outcome.
Lines: public key, message, signature, expected (1 accept, 0 reject)."""
import hashlib, random
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as ser
p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
random.seed(5131)
enc = lambda y, sign: (y | (sign << 255)).to_bytes(32, "little")
for _ in range(8):
    seed = bytes(random.randrange(256) for _ in range(32))
    msg = bytes(random.randrange(256) for _ in range(random.randrange(0, 40)))
    a = bytearray(hashlib.sha512(seed).digest()[:32]); a[0] &= 248; a[31] = (a[31] & 127) | 64
    R = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    sig = R + (int.from_bytes(a, "little") % L).to_bytes(32, "little")
    for pk, expected in ((enc(1, 0), 1),          # identity, canonical: small order is allowed
                         (enc(p + 1, 0), 0),      # same point, y >= p
                         (enc(1, 1), 0),          # x = 0 with the sign bit set
                         (enc(p - 1, 1), 0),      # x = 0 with the sign bit set, y = -1
                         (enc(p + 2, 0), 0)):     # y >= p, not on the curve anyway
        print(pk.hex(), msg.hex() or "-", sig.hex(), expected)
