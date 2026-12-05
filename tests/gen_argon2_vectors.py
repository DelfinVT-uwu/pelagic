"""Argon2 vectors from independent implementations: the reference `argon2`
command-line program (all three variants, any lanes and memory) and Python's
cryptography package (Argon2id with secret and associated data).
Lines: kind time memory lanes tagLen password salt secret ad tag (hex, '-' empty).
The CLI reads the password as one line and the salt as text, so those are
printable here."""
import random, subprocess, string
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
random.seed(9106)
h = lambda b: b.hex() or "-"
alnum = (string.ascii_letters + string.digits).encode()
text = lambda n: bytes(random.choice(alnum) for _ in range(n))
rb = lambda n: bytes(random.randrange(256) for _ in range(n))
kinds = {"d": "argon2d", "i": "argon2i", "id": "argon2id"}
for _ in range(90):
    kind = random.choice(["d", "i", "id", "id"])
    lanes = random.choice([1, 1, 2, 3, 4, 8])
    mem = random.choice([8 * lanes, 8 * lanes + 3, 16 * lanes, 64, 100, 256, 513])
    mem = max(mem, 8 * lanes)
    t = random.choice([1, 2, 3, 4])
    tag = random.choice([4, 16, 32, 33, 64, 65, 96, 100, 129])
    pw, salt = text(random.randrange(1, 40)), text(random.randrange(8, 30))
    out = subprocess.run(["argon2", salt.decode(), "-" + kind, "-t", str(t), "-k", str(mem), "-p", str(lanes), "-l", str(tag), "-r"],
                         input=pw, capture_output=True, check=True).stdout.strip().decode()
    print(kinds[kind], t, mem, lanes, tag, h(pw), h(salt), "-", "-", out)
for _ in range(40):
    lanes = random.choice([1, 2, 4])
    mem = max(8 * lanes, random.choice([16, 32, 64, 128]))
    t = random.choice([1, 2, 3])
    tag = random.choice([16, 32, 48])
    pw, salt, sec, ad = rb(random.randrange(0, 50)), rb(random.randrange(8, 40)), rb(random.choice([0, 8, 32])), rb(random.choice([0, 12, 50]))
    out = Argon2id(salt=salt, length=tag, iterations=t, lanes=lanes, memory_cost=mem, ad=ad or None, secret=sec or None).derive(pw)
    print("argon2id", t, mem, lanes, tag, h(pw), h(salt), h(sec), h(ad), out.hex())
