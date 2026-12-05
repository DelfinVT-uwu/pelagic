"""Random Ed25519 vectors from Python's cryptography package (OpenSSL).
Lines: seed, public key, message, signature (hex, '-' for empty), then a list of
tampered signatures that must be rejected: bit flips and S + L."""
import random
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as ser
random.seed(8032)
L = 2**252 + 27742317777372353535851937790883648493
rb = lambda n: bytes(random.randrange(256) for _ in range(n))
h = lambda b: b.hex() or "-"
lens = [0, 1, 2, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 1000] + [random.randrange(0, 400) for _ in range(120)]
for n in lens:
    seed, msg = rb(32), rb(n)
    key = Ed25519PrivateKey.from_private_bytes(seed)
    pk = key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    sig = key.sign(msg)
    bad = []
    for _ in range(3):
        b = bytearray(sig); i = random.randrange(64); b[i] ^= 1 << random.randrange(8); bad.append(bytes(b))
    s = int.from_bytes(sig[32:], "little")
    if s + L < 2**256:
        bad.append(sig[:32] + (s + L).to_bytes(32, "little"))
    print(h(seed), h(pk), h(msg), h(sig), ",".join(h(b) for b in bad))
