"""Random AEAD vectors from two independent implementations: Python's
cryptography package (OpenSSL) for ChaCha20-Poly1305 and a second independent implementation
for XChaCha20-Poly1305. Lines: kind key nonce aad plaintext sealed, hex, '-'
for empty. Also Poly1305 alone: poly key message tag."""
import random
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.poly1305 import Poly1305
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt as xenc
random.seed(8439)
rb = lambda n: bytes(random.randrange(256) for _ in range(n))
h = lambda b: b.hex() or "-"
edges = [0, 1, 2, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 1000, 1023, 1024]
lens = edges + [random.randrange(0, 600) for _ in range(120)]
for n in lens:
    k, nonce, aad, pt = rb(32), rb(12), rb(random.choice([0, 0, 1, 12, 16, 17, 33, 100])), rb(n)
    print("aead", h(k), h(nonce), h(aad), h(pt), h(ChaCha20Poly1305(k).encrypt(nonce, pt, aad or None)))
    xn = rb(24)
    print("xaead", h(k), h(xn), h(aad), h(pt), h(xenc(pt, aad or None, xn, k)))
    print("poly", h(k), h(pt), h(Poly1305.generate_tag(k, pt)))

# Extreme Poly1305 cases. With r = 1 the accumulator is a plain sum mod 2^130 - 5,
# so blocks of 0xff and 0xfc 0xff... drive it to, across and past the modulus,
# which random data practically never does.
blocks = [b"\xff" * 16, b"\xfc" + b"\xff" * 15, b"\xfb" + b"\xff" * 15, b"\xfd" + b"\xff" * 15,
          bytes(16), b"\xff" * 7, b"\xff" * 1, b"\xfc" + b"\xff" * 14]
keys = [b"\x01" + bytes(15) + bytes(16), b"\x01" + bytes(15) + b"\xff" * 16,
        b"\xff" * 32, b"\x02" + bytes(15) + bytes(16), bytes(32), b"\x00" * 12 + b"\x0f" + bytes(3) + b"\xff" * 16]
for key in keys:
    for _ in range(60):
        msg = b"".join(random.choice(blocks) for _ in range(random.randrange(1, 7)))
        print("poly", h(key), h(msg), h(Poly1305.generate_tag(key, msg)))
