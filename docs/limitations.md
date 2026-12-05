# Known limitations

Nobody outside the project has reviewed this code. Everything below is what the author found by testing.

## Secrets in memory

Secrets are wiped with volatile stores before they are released, so the C compiler cannot drop the write. This covers the Keccak, SHA-2 and BLAKE2 states, and the working copies of keys and seeds in ML-KEM, ML-DSA, SLH-DSA, Falcon, HQC, FrodoKEM, X25519, Ed25519, ChaCha20-Poly1305, AES, HMAC/HKDF, Argon2 and the hybrid KEM. It is best effort:

- Wiping happens on destruction, so it needs the default ARC/ORC memory manager. Under `--mm:refc` it does nothing.
- Values the compiler kept in registers or spilled to the stack are not wiped. Neither are the recursion temporaries in Falcon's sampler and key generation.
- Buffers you pass in or get back (private keys, shared secrets, `AesKey`, which has `wipe`) are yours to wipe.
- The library cannot lock pages or stop swapping.

## Timing

The code avoids secret-dependent branches and table lookups. A statistical test checks this on one x86-64 machine with two compilers. That is evidence, not proof: other CPUs are untested, and a compiler may still rewrite the code.

- Measured: ML-KEM, X25519, SHA3-256, SHA-256, HMAC-SHA256, Ed25519, AES-GCM, ChaCha20-Poly1305, HQC-1 decapsulation, FrodoKEM-640 decapsulation, Falcon-512 signing and ML-DSA-44 signing.
- Not measured: SLH-DSA, SHA-512, BLAKE2, HKDF and Classic McEliece.
- HKDF and HMAC are not meant for secret-dependent lengths.
- ML-KEM key generation time depends on the public matrix seed (rejection sampling). That is not secret, and the timing test reports it as informational.
- FrodoKEM decapsulation is only compared between a valid and an altered ciphertext.
- ML-DSA signing repeats until a candidate passes, as the standard says. The number of repetitions varies and is not secret. The test can only show a large dependence on the message, and it does not compare different secret keys.
- Falcon key generation has secret-dependent branches. It is a one-time operation and is not constant time. Signing uses the specified sampler, and its timing was compared for two messages only.
- HQC's decoder and Classic McEliece rely on masks that a compiler could in principle undo. HQC is measured for HQC-1 decapsulation only.

## Speed

- There is no fast path for ARM. Pure Nim runs on Linux arm64 and macOS in CI, at the speed of portable code.
- The README has the comparison with OpenSSL. SHA-512, ChaCha20-Poly1305 and AES-GCM are slower than OpenSSL even with `-d:pelagicSimd`. Pure Nim without the flag is slower everywhere.
- AES-GCM in pure Nim is table-free and bitsliced: about 77 MB/s (AES-256, one core). With `-d:pelagicSimd` and AES-NI it reaches about 4.8 GB/s. Reusing a nonce under one key breaks GCM, and preventing that is the caller's job.
- SLH-DSA signing takes about 25 ms (128f, SHA-2) up to several seconds for the slow sets, because the hashing is not optimized. Its timing is not measured.

## Algorithms

**HQC** is release v5.1.0 of the submission. NIST only had a draft of FIPS 207 when this was written, and the algorithm changed between releases (key format, sampling, XOF domain separators), so a final standard may give different keys and ciphertexts. On x86-64, HQC-1 takes about 1, 2 and 3 ms for key generation, encapsulation and decapsulation. HQC-5 takes 6, 13 and 26 ms.

**Falcon** is the round 3 scheme. FIPS 206 (FN-DSA) was a draft when this was written and changes the domain separation, so signatures from a final standard will differ. Floating point is emulated with integers, which keeps the arithmetic the same on every machine. On x86-64, key generation takes about 11 ms (Falcon-512) and 33 ms (Falcon-1024), signing 2 and 6 ms, verification 42 and 90 µs.

Ten mutants of Falcon survive. Each is equivalent or unreachable:
- a comparison that the next line repeats (centering at q/2);
- an addition whose low seven bits are always zero (the sticky bit of a sum);
- a PRNG refill threshold at a buffer position the sampler never asks for;
- the 31 sigma tail of the Gaussian (127 and the last table entry);
- the length of the lifting loop (`fglen`, and a step of 24 bits instead of 25), which gives the same reduced result;
- the exact norm of a signature right at the bound (about 1 in 10^7);
- the range check on G, since a key that fails it also fails at signing.

**Classic McEliece** is the round 4 scheme. It is not a NIST standard, ISO is standardising it, and a later release could change details. Public keys are large (261 KB to 1.36 MB). Key generation is slow and variable because it retries until the matrix is invertible: about 0.1 to 5 seconds per key on x86-64. Decapsulation takes 60 to 330 ms. A malformed public key or ciphertext length, or non-zero padding bits for mceliece6960119, raises `McElieceError`, where the reference returns an error code.

Of 43 McEliece mutants, 38 are caught. Four are equivalent: the top byte of the stored pivot mask (the 32 pivots fall in the low columns of their 64-column window), the width switch in the control-bit recursion at w = 10 (both branches pack the same values), and the two masks for the padding bits above column n, which are zero already. One is not caught: comparing 2t - 1 instead of 2t syndrome entries in decapsulation. Telling it apart needs a ciphertext crafted to match all but the last entry, and the tests do not build one.
