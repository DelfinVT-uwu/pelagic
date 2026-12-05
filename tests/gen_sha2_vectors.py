"""Reference vectors for tsha2.nim from Python's hashlib, hmac and cryptography
(independent implementations). Output lines: kind, hex fields..., expected."""
import hashlib, hmac, random
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
random.seed(180)
rb = lambda n: bytes(random.randrange(256) for _ in range(n))
h = lambda b: b.hex() or "-"
edges = [0, 1, 55, 56, 57, 63, 64, 65, 111, 112, 113, 119, 120, 127, 128, 129, 191, 192, 255, 256, 1000]
lens = edges + [random.randrange(0, 700) for _ in range(150)]
for n in lens:
    d = rb(n)
    print("sha256", h(d), hashlib.sha256(d).hexdigest())
    print("sha512", h(d), hashlib.sha512(d).hexdigest())
    for name in ("sha224", "sha384", "sha512_224", "sha512_256"):
        print(name, h(d), hashlib.new(name, d).hexdigest())
for _ in range(250):
    key, msg = rb(random.choice([0, 1, 16, 32, 63, 64, 65, 100, 128, 129, 200])), rb(random.randrange(0, 300))
    print("hmac256", h(key), h(msg), hmac.new(key, msg, hashlib.sha256).hexdigest())
    print("hmac512", h(key), h(msg), hmac.new(key, msg, hashlib.sha512).hexdigest())
for _ in range(200):
    ikm, salt, info = rb(random.randrange(1, 80)), rb(random.choice([0, 0, 13, 32, 64])), rb(random.choice([0, 5, 10, 40]))
    for name, alg, hl in (("hkdf256", hashes.SHA256(), 32), ("hkdf512", hashes.SHA512(), 64)):
        length = random.choice([1, 16, 32, 42, 64, 100, 255 * hl])
        okm = HKDF(algorithm=alg, length=length, salt=salt or None, info=info).derive(ikm)
        print(name, h(ikm), h(salt), h(info), length, okm.hex())
