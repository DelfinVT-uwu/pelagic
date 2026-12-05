"""Checks that the two sampling tables of the Falcon port equal the reference's:
the 72-bit cumulative table of the half Gaussian (sign.c, `dist`) and the 27
thresholds of the key generation Gaussian (keygen.c, `gauss_1024_12289`).
Usage: check_falcon_tables.py <path to the reference checkout>"""
import re, sys

def numbers(text, start, end):
    i = text.index(start)
    j = text.index(end, i)
    body = re.sub(r"/\*.*?\*/", "", text[i:j], flags=re.S)
    return [int(x) for x in re.findall(r"\b(\d+)(?:'?u(?:32|64)?)?(?![\w])", body.split("=", 1)[1])]

ref = sys.argv[1] + "/crypto_sign/falcon-512/clean/"
mine = open("src/pelagic/falcon.nim").read()
keygen = open("src/pelagic/falcon_keygen.nim").read()
a = numbers(open(ref + "sign.c").read(), "static const uint32_t dist[] =", "};")
b = numbers(mine, "const dist = [", "]")
assert a == b and len(a) == 54, f"gaussian0 table differs: {len(a)} vs {len(b)} entries"
c = numbers(open(ref + "keygen.c").read(), "gauss_1024_12289[] =", "};")
d = numbers(keygen, "const gauss1024 = [", "]")
assert c == d and len(c) == 27, f"keygen Gaussian table differs: {len(c)} vs {len(d)} entries"
print("OK: the gaussian0 table (54 values) and the key generation table (27 values) equal the reference")
