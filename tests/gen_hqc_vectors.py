"""Extracts HQC known-answer vectors from the official KAT files of the HQC
team's repository (release v5.1.0, public
domain) and recovers the randomness each one used by running the NIST AES-256
CTR-DRBG that produced them.
Usage: gen_hqc_vectors.py <path to the hqc repository> [entries per set]
Lines: set keygenRandomness pk sk encapsRandomness ct ss (hex)."""
import sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

root = sys.argv[1] + "/kats/ref/"
count = int(sys.argv[2]) if len(sys.argv) > 2 else 2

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

for name, k in (("hqc-1", 16), ("hqc-3", 24), ("hqc-5", 32)):
    entries, cur = [], {}
    for line in open(f"{root}{name}/PQCkemKAT_32.rsp"):
        line = line.strip()
        if "=" in line:
            key, v = [x.strip() for x in line.split("=", 1)]
            cur[key] = v
            if key == "ss":
                entries.append(cur)
                cur = {}
                if len(entries) == count:
                    break
    for e in entries:
        d = Drbg(bytes.fromhex(e["seed"]))
        key_rand = d.random(32)
        enc_rand = d.random(k) + d.random(16)
        print(name.upper(), key_rand.hex(), e["pk"].lower(), e["sk"].lower(), enc_rand.hex(), e["ct"].lower(), e["ss"].lower())
