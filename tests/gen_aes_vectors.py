"""Random AES and AES-GCM cases computed with OpenSSL (Python cryptography).
Lines: ecb keyhex blockhex ciphertexthex
       gcm keyhex noncehex aadhex plaintexthex sealedhex (empty field is '-')"""
import os, random
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
rng = random.Random(197)
h = lambda b: b.hex() or "-"
for klen in (16, 24, 32):
    for _ in range(40):
        k, b = rng.randbytes(klen), rng.randbytes(16)
        e = Cipher(algorithms.AES(k), modes.ECB()).encryptor()
        print("ecb", k.hex(), b.hex(), (e.update(b) + e.finalize()).hex())
for klen in (16, 32):
    for _ in range(150):
        k = rng.randbytes(klen)
        nonce = rng.randbytes(rng.choice([12, 12, 12, 8, 13, 16, 60]))
        aad = rng.randbytes(rng.choice([0, 1, 15, 16, 17, 40]))
        pt = rng.randbytes(rng.choice([0, 1, 15, 16, 17, 31, 32, 33, 100, 255]))
        sealed = AESGCM(k).encrypt(nonce, pt, aad or None)
        print("gcm", k.hex(), h(nonce), h(aad), h(pt), sealed.hex())
