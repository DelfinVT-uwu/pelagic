# Test vectors

Taken unmodified from their official sources, retrieved on 2026-12-03.

| Directory | Source | Licence |
|---|---|---|
| `acvp/` | usnistgov/ACVP-Server, `gen-val/json-files/ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203` (`prompt.json`, `expectedResults.json`) | NIST publication, US government work (public domain) |
| `acvp/` (mldsa-*) | usnistgov/ACVP-Server, `gen-val/json-files/ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204`, `ML-DSA-sigVer-FIPS204` | NIST publication, US government work (public domain) |
| `acvp/` (slhdsa-keyGen) | usnistgov/ACVP-Server, `gen-val/json-files/SLH-DSA-keyGen-FIPS205` | NIST publication, US government work (public domain) |
| `wycheproof/` | C2SP/wycheproof, `testvectors_v1`: x25519, ed25519, chacha20_poly1305, xchacha20_poly1305, aes_gcm, hkdf_sha256/512, hmac_sha256/512, mlkem_512/768/1024, mlkem_768_semi_expanded_decaps, mldsa_44/65/87_verify (retrieved 2026-12-04) | Apache-2.0 |
| `cctv/` | C2SP/CCTV, `ML-KEM/intermediate`, `strcmp`, `unluckysample`, `modulus` | CC0 1.0 |

The CCTV files date from December 2023 and follow the FIPS 203 initial
draft. See the comment in `tests/tkat.nim` for what that means for key
generation.

The SLH-DSA signature generation and verification vectors (about 70 MB) are
not stored here. `tests/fetch_vectors.sh` downloads them from the same
repository; `tests/tslhdsa.nim` uses them when present.
