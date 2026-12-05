# How correctness is checked

Passing all of this does not make the library secure. It shows what was tried and what each check can and cannot catch.

## General

- Known answers from the standards.
- Malformed input (`tests/tfuzz.nim`): about 22,000 random, truncated, extended and bit-flipped keys, ciphertexts, signatures and sealed messages across the KEMs, signatures and AEADs. Each must be rejected or handled without a crash. A signature or sealed message changed in place must never verify. The test also runs under ASan and UBSan.
- Differential tests: thousands of random inputs compared with an independent implementation (Python `hashlib`), including inputs and outputs fed in random chunks, and lengths around every block boundary.
- Everything runs with checks on, with `-d:danger`, and under AddressSanitizer and UBSan (clang; gcc 16 gives a false positive on Nim's thread-local error flag).
- Official vectors (`tests/tkat.nim`): 2,844 pass. These are NIST ACVP for the final FIPS 203 (75 key generations, 75 encapsulations, 30 decapsulations including implicit rejection, 60 key checks) and C2SP/CCTV (encapsulation and decapsulation edge cases, and 2,595 invalid encapsulation keys, all rejected). CCTV's key generation vectors follow the draft standard, so they are not used for that step; see the comment in the test.
- Project Wycheproof (3,444 cases): X25519, Ed25519, ChaCha20-Poly1305, XChaCha20-Poly1305, AES-GCM, HKDF, HMAC, ML-KEM (including decapsulation key validation) and ML-DSA verification all pass, and every invalid case is rejected.
- Mutation checks: the tests were run against deliberately broken versions of the code (a wrong zeta, the compression constant, the final inverse-NTT factor, the noise parameter, the sampling indices, the rejection key and so on), and each break made them fail. Per-algorithm counts are below.

## Timing

`tests/ttiming.nim` is a dudect-style Welch t-test. Each test runs in three independent batches, and a leak is reported only if |t| exceeds 4.5 in all three. Single batches sometimes cross 4.5 from machine noise, which is why all three are required. A deliberately leaky comparison is used as a positive control, and it is detected at |t| in the thousands.

No dependence was found for:
- ML-KEM decapsulation (valid against tampered, and two valid ciphertexts), key generation and encapsulation;
- X25519 (all-zero against all-one scalar) and SHA3-256 input;
- with `-d:pelagicSimd` also X25519, AES-256-GCM and ChaCha20-Poly1305 sealing and opening;
- SHA-256, HMAC-SHA256, Ed25519 signing and public key (seed all zero against all one), with and without the flag;
- Falcon-512 signing for two messages with fresh randomness (2,000 signatures per batch, |t| 0.9 and 0.8 with and without the flag);
- ML-DSA-44 signing for two messages.

The Falcon and ML-DSA tests can only show a large dependence. The vector transform paths and SLH-DSA are not timing-tested. All of this is statistical evidence from one x86-64 machine, not a proof.

## Per algorithm

**ML-KEM.** The public key from the same seed equals OpenSSL's, each side opens the other's ciphertexts, and tampered ciphertexts give the same implicit-rejection secret on both sides. That is 36 key pairs by 4 checks, for all three parameter sets.

**Hybrid.** OpenSSL's encapsulations and ours are each opened by the other side, and a tampered ML-KEM part gives the same implicit-rejection secret in both. Swapping the two halves of the key, ciphertext or secret makes the test fail.

**ML-DSA.** NIST ACVP for FIPS 204 matches exactly: 75 key generations, 360 signatures (deterministic and hedged; external, internal and external-mu interfaces; pre-hash with all twelve hash functions) and 180 verifications, 144 of them invalid signatures. OpenSSL agrees on the public key from a seed and on deterministic signatures, and each side verifies the other's.
- `tests/tmldsa_math.nim` checks, over all 8,380,417 residues, that Power2Round and Decompose reconstruct their input with the right ranges, and that a hint always recovers the high bits of r + z, for both values of gamma2. It also checks that the NTT product equals negacyclic convolution computed the slow way, the Montgomery and centered reduction bounds, bit packing, SampleInBall weight, and the strict hint decoder (unordered, repeated, overfull and non-zero padding).
- `tests/tmldsa_robust.nim` alters every byte of a signature of each parameter set and requires rejection.
- Mutations of the zeta root, the Montgomery constant, both decomposition constants, SampleInBall, tau, beta, the hint rules and the reduction constant are all detected.

**SLH-DSA.** Every NIST ACVP case matches for all twelve parameter sets: 120 key generations, 624 signatures (deterministic and hedged; external, internal and pre-hash) and 504 verifications, 432 of them invalid signatures that are rejected.
- The full run takes hours (`PELAGIC_SLH_PER_GROUP=0`). The default test runs the first two cases of each group. The large files come from `tests/fetch_vectors.sh`.
- OpenSSL agrees on the public key from seeds and on deterministic signatures for the six fast sets and the two smallest slow ones, and each side verifies the other's.
- Altering every byte of one SHA2-128f signature, and a stride of bytes of the other fast sets, one at a time, is always rejected.
- Eighteen mutations (address layout, WOTS+ checksum and chains, Merkle authentication paths, FORS indexing, digest splitting, MGF1 and the hash midstate) are each detected.

**Classic McEliece.** The comparisons with the reference implementation need `PELAGIC_REFERENCE`, a path to a checkout of the reference code.
- For McEliece, the known-answer entry for each of the ten sets (seed, keys, ciphertext, shared secret) is rebuilt from the NIST AES-256 CTR-DRBG output and must hash to the value in `META.yml`, so no reference code runs for that check.
- `tests/tmceliece.nim` compares with the reference for random seeds and randomness, including the key that a corrupted ciphertext decapsulates to. It checks that the mceliece6960119 padding bits are enforced bit by bit, and it feeds the reference hand-built randomness (repeated indices, and values at or beyond n).
- It passes on Nim 2.0.16 and 2.4.2 and under AddressSanitizer and UBSan.

**HQC.** All 300 official known-answer vectors (100 per parameter set) reproduce the public key, secret key, ciphertext and shared secret. They only cover valid ciphertexts, so `tests/thqc_oracle.nim` compares with the reference implementation on:
- random and altered ciphertexts (the implicit rejection key);
- received words beyond the decoding capacity of both codes;
- random polynomial products.

That is 378 comparisons. It needs a checkout of the reference and `PELAGIC_HQC_REF`; see `pelagic.nimble`. Other checks:
- The Reed-Solomon and Reed-Muller decoders correct every pattern up to their guaranteed capacity.
- The Karatsuba product equals a schoolbook product and satisfies the ring identities.
- The rejection threshold is floor(2^24 / n) * n, and the Barrett reduction equals the remainder for all 2^24 candidates.
- Mutations of the field, both codes, the sampling, the domain bytes and the decapsulation check were caught, except two shown to be equivalent (a degree-mask width, and a loop bound whose extra terms are always zero).

**FrodoKEM.** Twelve official known-answer vectors (two per variant, SHAKE and AES, sets 640, 976 and 1344) reproduce the public key, secret key, ciphertext and shared secret byte for byte, from the randomness the NIST generator produced (`tests/gen_frodo_vectors.py`). Altered ciphertexts give exactly F(ct' || s). Mutations of the noise table, domain bytes, packing, encoding, the re-encryption check and the AES matrix layout are caught.

**Ed25519.** Public keys and deterministic signatures are identical to OpenSSL's for 134 random seeds and messages. Bit-flipped signatures, and signatures with S replaced by S + L, are rejected. Following RFC 8032 section 5.1.3, public keys with a non-canonical y, or with x = 0 and the sign bit set, are rejected. OpenSSL accepts those, so the 40 such cases are checked against the standard instead of against OpenSSL. Small-order public keys are accepted, as in the RFC equation. Sixteen mutations (curve constants, group order, decoding checks, scalar reduction, hash order, ladder swap) are each detected.

**AES and AES-GCM.**
- The bitsliced S-box layer equals the scalar S-box on every byte value in all 64 lanes, in both directions. The plane ShiftRows and MixColumns equal the byte versions on random states.
- FIPS 197 vectors, the tags published with the GCM specification and 420 cases from OpenSSL match. 900 messages with a changed ciphertext, tag or additional data are rejected.
- Twenty-five mutations (circuit gates, affine constants, plane shifts and masks, key schedule, counter, GHASH constant and length block, tag comparison) are caught.

**Argon2.** The RFC 9106 vector and 130 random cases match the reference program and OpenSSL for all three variants, one to eight lanes, memory sizes that are not a multiple of 4 x lanes, one to four passes, and tag lengths 4 to 129 (both sides of the 64-byte boundary of the hash extension). Sixteen mutations (compression function, addressing, reference windows, address-block counters, final folding) are each detected. With 64 MiB, three passes and one lane it takes about 134 ms, against 152 ms for the reference program on the same machine. Lanes run one after another, not in parallel.

**BLAKE2.** One input of 4.2 GiB was also compared with `hashlib` by hand, to cover the high counter word that the regular vectors never reach.
