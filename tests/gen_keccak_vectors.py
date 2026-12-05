"""Generate differential test vectors for SHA-3/SHAKE using Python's hashlib
(an independent implementation). Usage: python3 gen_keccak_vectors.py > out.txt"""
import hashlib, random
random.seed(20261203)
# lengths chosen to hit every rate boundary (72, 104, 136, 144, 168) +-1 and 0
edges = [0, 1, 2, 71, 72, 73, 103, 104, 105, 135, 136, 137, 143, 144, 145, 167, 168, 169, 200, 335, 336, 337, 1000]
algs = [("sha3_224", None), ("sha3_256", None), ("sha3_384", None), ("sha3_512", None),
        ("shake_128", 1), ("shake_256", 1)]
for n in edges + [random.randrange(0, 1500) for _ in range(300)]:
    data = bytes(random.randrange(256) for _ in range(n))
    for name, xof in algs:
        h = getattr(hashlib, name)(data)
        if xof:
            outlen = random.choice([0, 1, 16, 32, 64, 135, 136, 137, 168, 169, 500])
            exp = h.hexdigest(outlen)
        else:
            outlen = h.digest_size
            exp = h.hexdigest()
        print(name, outlen, data.hex() or "-", exp or "-")
