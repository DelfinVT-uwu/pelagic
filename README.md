# pelagic

[![ci](https://github.com/DelfinVT-uwu/pelagic/actions/workflows/ci.yml/badge.svg)](https://github.com/DelfinVT-uwu/pelagic/actions/workflows/ci.yml)
[![docs](https://github.com/DelfinVT-uwu/pelagic/actions/workflows/docs.yml/badge.svg)](https://delfinvt-uwu.github.io/pelagic/)
![license](https://img.shields.io/badge/license-Apache--2.0-blue)
![platforms](https://img.shields.io/badge/tested%20on-Linux%20%7C%20macOS%20%7C%20Windows-brightgreen)
![nim](https://img.shields.io/badge/nim-%E2%89%A5%202.0.0-yellow)
![status](https://img.shields.io/badge/status-experimental%2C%20not%20audited-red)

Cryptography for Nim, with post-quantum algorithms. Written in Nim from the
public standards and tested against independent implementations.

> **Experimental. Not audited. Do not use it to protect real data yet.**
> It has had no outside review, and there is room to make it faster and
> better. No resistance to side-channel attacks is claimed beyond the
> statistical checks listed in [docs/verification.md](docs/verification.md).

## What it contains

| Area | Algorithms | Standard |
|---|---|---|
| Key encapsulation | ML-KEM-512/768/1024 | FIPS 203 |
| | X25519MLKEM768 hybrid | draft-ietf-tls-ecdhe-mlkem |
| | FrodoKEM-640/976/1344 (SHAKE and AES) | FrodoKEM specification |
| | HQC-1/3/5 | HQC v5.1.0 (FIPS 207 is a draft) |
| | Classic McEliece, ten parameter sets | round 4 |
| Signatures | ML-DSA-44/65/87, HashML-DSA | FIPS 204 |
| | SLH-DSA, 12 parameter sets, HashSLH-DSA | FIPS 205 |
| | Falcon-512/1024 | round 3 (not yet FN-DSA) |
| | Ed25519 | RFC 8032 |
| Key exchange | X25519 | RFC 7748 |
| Authenticated encryption | AES-128/192/256-GCM | FIPS 197, SP 800-38D |
| | ChaCha20-Poly1305, XChaCha20-Poly1305 | RFC 8439, draft-irtf-cfrg-xchacha |
| Hashing and KDF | SHA-2 family, HMAC, HKDF | FIPS 180-4, RFC 2104, RFC 5869 |
| | SHA3-224/256/384/512, SHAKE128/256 | FIPS 202 |
| | BLAKE2b, BLAKE2s | RFC 7693 |
| | Argon2d, Argon2i, Argon2id | RFC 9106 |

Secrets are overwritten with volatile stores before they are released, on a
best-effort basis ([limits](docs/limitations.md)).

## Install

Requires Nim 2.0.0 or newer. No dependencies. The pure-Nim test suite runs in
CI on Linux (x86-64 and arm64), macOS (Apple Silicon) and Windows, with Nim
2.0.16 and the current stable release.

```
nimble install pelagic
```

## Use

Every module is imported on its own, for example `import pelagic/mlkem`.

```nim
import pelagic/mlkem
let (ek, dk) = keyGen(MlKem768)
let (ct, secretA) = encaps(MlKem768, ek)
doAssert decaps(MlKem768, dk, ct) == secretA
```

```nim
import pelagic/hybrid
let (pub, priv) = hybridKeyGen()
let (ct, secretA) = hybridEncaps(pub)
doAssert hybridDecaps(priv, ct) == secretA
```

```nim
import pelagic/mldsa
let msg = @[byte 1, 2, 3]
let (pk, sk) = keyGen(MlDsa65)
let sig = sign(MlDsa65, sk, msg, context = [])
doAssert verify(MlDsa65, pk, msg, sig)
```

```nim
import pelagic/ed25519
let pk = publicKey(seed)          # seed: 32 random bytes
let sig = sign(seed, message)
doAssert verify(pk, message, sig)
```

```nim
import pelagic/aes
let key = expandKey(key32)        # 16, 24 or 32 bytes
let sealed = gcmSeal(key, nonce12, plaintext, aad)
let plain = gcmOpen(key, nonce12, sealed, aad)   # raises AeadError if altered
```

```nim
import pelagic/chacha20poly1305
let sealed = xseal(key, nonce24, plaintext, aad)
let plain = xopen(key, nonce24, sealed, aad)     # raises AeadError if altered
```

```nim
import pelagic/argon2
let key = argon2(argon2id, password, salt16, tagLen = 32, timeCost = 3, memoryKiB = 65536)
```

```nim
import pelagic/keccak
echo sha3_256(@[byte 1, 2, 3])
var xof = initShake256()
xof.absorb("hello")
var out32: array[32, byte]
xof.squeeze(out32)
```

Random inputs come from the operating system (`pelagic/entropy`). Authenticated
decryption raises `AeadError` and never returns unauthenticated plaintext. A
nonce must never repeat under one key.

## Fast path

By default the library is pure Nim: no C, no assembly, no dependencies beyond
the standard library. On x86-64 with gcc or clang you can opt in to a faster
path:

```
nim c -d:release -d:pelagicSimd yourprogram.nim
```

This compiles `src/pelagic/native/x86.c`, which holds inline assembly and
vector code for AES-NI, VAES, PCLMULQDQ, SHA-NI, AVX2 and BMI. Each routine is
used only when the processor reports the instructions it needs, and anything
else falls back to the Nim code. The Nim code is the reference: the test suite
compares the two paths on 2,801 size and key combinations, and runs the main
tests under both.

## Comparison with OpenSSL

Hashes and ciphers are MB/s on 8 KiB inputs, one thread. Public-key operations
are operations per second. Higher is better.

**GitHub Actions runner, AMD EPYC 9V74, OpenSSL 3.5.5.** Everything below ran on
the same machine in one run of the `bench` workflow, so anyone can repeat it
(Actions tab, "bench", Run workflow). Runners are shared virtual machines and
GitHub assigns a different CPU model from run to run, so repeat runs differ.

| | pure Nim | `-d:pelagicSimd` | OpenSSL 3.5.5 |
|---|---|---|---|
| SHA-256 | 318 | 1,782 | 1,757 |
| SHA-512 | 449 | 705 | 854 |
| SHA3-256 | 440 | 474 | 478 |
| BLAKE2b | 808 | 808 | 938 |
| AES-256-GCM | 58 | 3,931 | 8,600 |
| ChaCha20-Poly1305 | 378 | 1,371 | 3,738 |
| X25519 | 10.4k | 23.1k | 31.7k |
| Ed25519 sign | 13.3k | 25.2k | 27.8k |
| Ed25519 verify | 8.1k | 13.6k | 9.9k |

On this CPU pelagic with the fast path is level with OpenSSL on SHA-256, SHA3-256
and Ed25519 verification and behind on the rest. AES-GCM is 2.2 times slower and
ChaCha20-Poly1305 2.7 times slower. On another run (EPYC 9V45, which has AVX-512)
OpenSSL's AES-256-GCM reached 16.4 GB/s against our 4.7. Pure Nim is slower than
OpenSSL in every row.

**Post-quantum, author's laptop (Intel i5-12500H), OpenSSL 4.1.0.** OpenSSL 3.5.5
on the runner has no ML-KEM or ML-DSA in `openssl speed`, so these were measured
locally, with the same caveat that it is one machine and one run.

| | pure Nim | `-d:pelagicSimd` | OpenSSL 4.1.0 |
|---|---|---|---|
| ML-KEM-768 keygen | 27.8k | 42.2k | 32.1k |
| ML-KEM-768 encaps | 26.7k | 46.6k | 51.5k |
| ML-KEM-768 decaps | 21.4k | 40.8k | 31.2k |
| ML-DSA-65 keygen | 8.8k | 14.0k | 11.7k |
| ML-DSA-65 sign | 2.7k | 5.5k | 5.3k |
| ML-DSA-65 verify | 10.3k | 19.9k | 18.1k |

Here the fast path is ahead on ML-KEM keygen and decaps and on ML-DSA keygen and
verify, behind on ML-KEM encaps and about level on ML-DSA signing. Treat all of
this with care:

- Differences under about 10% are within noise.
- OpenSSL here is a distribution build. A build tuned for the CPU, or another
  version, will differ.
- Algorithms that OpenSSL does not ship (FrodoKEM, HQC, Classic McEliece,
  Falcon) are not compared.
- Speed is not security. OpenSSL has decades of review and pelagic has none.

How the two differ technically:

| | pelagic | OpenSSL |
|---|---|---|
| Language | Nim; optional C with inline assembly for x86-64 | C and per-architecture assembly |
| Dependencies | none | none for the library itself, large codebase |
| AES without hardware | bitsliced, no lookup tables | table-based or hardware-only paths |
| Post-quantum | ML-KEM, ML-DSA, SLH-DSA, FrodoKEM, HQC, Classic McEliece, Falcon, hybrid | ML-KEM, ML-DSA, SLH-DSA, hybrids; others through providers |
| Constant time | by construction, checked with a statistical timing test on one machine | by construction and long review |
| Review and audit | none | extensive |
| Platforms | pure mode tested on Linux x86-64 and arm64, macOS arm64, Windows; fast path x86-64 only | all major platforms |

## Tests

```
nimble test
```

The suite uses official known-answer vectors (NIST ACVP, CCTV, RFC and
specification vectors, Project Wycheproof), differential tests against OpenSSL
and other independent implementations, mutation checks and a timing test. Some
tests need OpenSSL 3.5 or newer with headers, and the oracle tests need
checkouts of the reference code (see `pelagic.nimble`). Full detail is in
[docs/verification.md](docs/verification.md). Known limits and open items are in
[docs/limitations.md](docs/limitations.md).

## Licence

Apache-2.0, see `LICENSE`. Notices that some included parts require are in
`NOTICE`.
