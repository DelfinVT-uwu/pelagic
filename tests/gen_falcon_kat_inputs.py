"""Derives, for Falcon-512 and Falcon-1024, the randomness behind the one
known-answer entry that the reference (the reference sources)
generates for each scheme, and prints the SHA-256 that the reference publishes for the
complete entry in each scheme's META.yml.

the reference builds the entry with the NIST AES-256 CTR-DRBG: seed and message come
from a DRBG started on the bytes 0..47; the key pair and the signature then use a
DRBG started on that seed (key generation seed, then signing nonce and sampler
seed). Usage: gen_falcon_kat_inputs.py <path to the reference checkout>
Lines: name seed msg keygenSeed nonce samplerSeed expectedSha256 (hex)."""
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

root = sys.argv[1]
for name in ("falcon-512", "falcon-1024"):
    meta = open(f"{root}/crypto_sign/{name}/META.yml").read()
    sha = re.search(r"nistkat-sha256: ([0-9a-f]{64})", meta).group(1)
    d = Drbg(bytes(range(48)))
    seed = d.random(48)
    msg = d.random(33)
    d = Drbg(seed)
    print(name, seed.hex(), msg.hex(), d.random(48).hex(), d.random(40).hex(), d.random(48).hex(), sha)
