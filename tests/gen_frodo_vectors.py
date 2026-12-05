"""Extracts FrodoKEM known-answer vectors (SHAKE and AES variants) from the official
KAT files of github.com/microsoft/PQCrypto-LWEKE (MIT licence) and recovers the
randomness each test used by running the NIST AES-256 CTR-DRBG that produced
them, so that the Nim implementation can be fed the same randomness.
Usage: gen_frodo_vectors.py <path to PQCrypto-LWEKE> [entries per set]
Lines: n keygenRandomness pk sk encapsRandomness ct ss (hex)."""
import sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

root = sys.argv[1] + "/FrodoKEM/KAT/"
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

# n: (file tag, CRYPTO_BYTES, bytes in mu)
sets = {640: ("19888", 16, 16), 976: ("31296", 24, 24), 1344: ("43088", 32, 32)}
for n, (tag, ss_len, mu_len), variant in [(n, v, w) for w in ("", "aes") for n, v in sets.items()]:
    entries, cur = [], {}
    kat = f"{root}PQCkemKAT_{tag}{'' if variant else '_shake'}.rsp"
    for line in open(kat):
        line = line.strip()
        if "=" in line:
            k, v = [x.strip() for x in line.split("=", 1)]
            cur[k] = v
            if k == "ss":
                entries.append(cur)
                cur = {}
                if len(entries) == count:
                    break
    for e in entries:
        d = Drbg(bytes.fromhex(e["seed"]))
        key_rand = d.random(ss_len + 2 * ss_len + 16)
        enc_rand = d.random(mu_len + 2 * ss_len)
        print(f"{n}{variant}", key_rand.hex(), e["pk"].lower(), e["sk"].lower(), enc_rand.hex(), e["ct"].lower(), e["ss"].lower())
