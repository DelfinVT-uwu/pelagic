"""Random X25519 vectors from Python's cryptography package (an independent
implementation). Lines: scalar, u, result, all hex. The u values include
non-canonical encodings (u >= p) and values with the top bit set."""
import random
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
random.seed(7748)
p = 2**255 - 19
rb = lambda n: bytes(random.randrange(256) for _ in range(n))
us = [rb(32) for _ in range(300)]
us += [(p + k).to_bytes(32, "little") for k in range(0, 19)]
us += [(2**255 - 1).to_bytes(32, "little"), bytes(32), (1).to_bytes(32, "little"), (p - 1).to_bytes(32, "little")]
for u in us:
    s = rb(32)
    try:
        r = X25519PrivateKey.from_private_bytes(s).exchange(X25519PublicKey.from_public_bytes(u))
    except ValueError:
        r = bytes(32)
    print(s.hex(), u.hex(), r.hex())
