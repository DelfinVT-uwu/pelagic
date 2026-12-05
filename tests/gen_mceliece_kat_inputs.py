"""Derives, for the ten Classic McEliece sets of the reference
(the reference sources), the randomness behind the
one known-answer entry the reference generates for each, and prints the SHA-256 that
the reference publishes for the complete entry in each META.yml.

The entry is built with the NIST AES-256 CTR-DRBG: the seed comes from a DRBG
started on the bytes 0..47; key generation then draws 32 bytes, and each
encapsulation attempt draws 4t bytes (2t for mceliece8192128) as a separate
request. Usage: gen_mceliece_kat_inputs.py <path to the reference checkout>
Lines: name seed keygenSeed encapsulationChunks expectedSha256 (hex)."""
import re, sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

class Drbg:
    def __init__(self, seed):
        self.key, self.v = bytes(32), bytes(16)
        self._update(seed)
    def _inc(self):
        self.v = ((int.from_bytes(self.v, "big") + 1) % (1 << 128)).to_bytes(16, "big")
    def _ecb(self, block):
        e = Cipher(algorithms.AES(self.key), modes.ECB()).encryptor()
        return e.update(block) + e.finalize()
    def _update(self, data):
        t = b""
        for _ in range(3):
            self._inc()
            t += self._ecb(self.v)
        if data:
            t = bytes(a ^ b for a, b in zip(t, data))
        self.key, self.v = t[:32], t[32:]
    def random(self, n):
        out = b""
        while len(out) < n:
            self._inc()
            out += self._ecb(self.v)
        self._update(None)
        return out[:n]

T = {"348864": 64, "460896": 96, "6688128": 128, "6960119": 119, "8192128": 128}
root = sys.argv[1]
for num, t in T.items():
    for suffix in ("", "f"):
        name = "mceliece" + num + suffix
        meta = open(f"{root}/crypto_kem/{name}/META.yml").read()
        sha = re.search(r"nistkat-sha256: ([0-9a-f]{64})", meta).group(1)
        d = Drbg(bytes(range(48)))
        seed = d.random(48)
        d = Drbg(seed)
        keygen = d.random(32)
        chunk = 2 * t if num == "8192128" else 4 * t
        chunks = b"".join(d.random(chunk) for _ in range(8))
        print(name, seed.hex(), keygen.hex(), chunks.hex(), sha)
