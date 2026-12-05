"""Random BLAKE2b and BLAKE2s vectors from Python's hashlib (an independent
implementation). Lines: kind, outLen, key, data, digest (hex, '-' for empty)."""
import hashlib, random
random.seed(7693)
rb = lambda n: bytes(random.randrange(256) for _ in range(n))
h = lambda b: b.hex() or "-"
for name, bs, maxk, maxo in (("blake2b", 128, 64, 64), ("blake2s", 64, 32, 32)):
    edges = [0, 1, bs - 1, bs, bs + 1, 2 * bs - 1, 2 * bs, 2 * bs + 1, 3 * bs, 1000]
    for n in edges + [random.randrange(0, 600) for _ in range(120)]:
        for _ in range(2):
            o = random.choice([maxo, maxo, 1, 16, 20, random.randrange(1, maxo + 1)])
            k = rb(random.choice([0, 0, 0, 1, 16, maxk // 2, maxk - 1, maxk]))
            d = rb(n)
            print(name, o, h(k), h(d), getattr(hashlib, name)(d, digest_size=o, key=k).hexdigest())
