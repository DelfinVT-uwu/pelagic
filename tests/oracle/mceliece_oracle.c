/* Runs one the reference Classic McEliece set with caller-supplied randomness.
   stdin: one hex line, the concatenated bytes randombytes() hands out in order
   (32 for key generation, then the encapsulation chunks).
   stdout: pk, sk, ct, ss, the shared secret from decapsulation, and the one from
   decapsulating a copy of ct with its first byte flipped, as hex lines. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "randombytes.h"

static unsigned char *pool;
static size_t poolLen, poolPos;

#define CAT2(a, b) a##b
#define CAT(a, b) CAT2(a, b)
#define FN(x) CAT(NS, x)
int randombytes(uint8_t *x, size_t n) {
    if (poolPos + n > poolLen) { fprintf(stderr, "out of randomness\n"); exit(2); }
    memcpy(x, pool + poolPos, n);
    poolPos += n;
    return 0;
}

static void put(const unsigned char *b, size_t n) {
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

int main(void) {
    static char line[1 << 16];
    if (!fgets(line, sizeof line, stdin)) return 1;
    poolLen = strlen(line) / 2;
    pool = malloc(poolLen);
    for (size_t i = 0; i < poolLen; i++) { unsigned v; sscanf(line + 2 * i, "%2x", &v); pool[i] = v; }
    unsigned char *pk = malloc(FN(_CRYPTO_PUBLICKEYBYTES)), *sk = malloc(FN(_CRYPTO_SECRETKEYBYTES));
    unsigned char ct[FN(_CRYPTO_CIPHERTEXTBYTES)], ss[FN(_CRYPTO_BYTES)], ss2[FN(_CRYPTO_BYTES)];
    if (FN(_crypto_kem_keypair)(pk, sk)) return 3;
    if (FN(_crypto_kem_enc)(ct, ss, pk)) return 4;
    if (FN(_crypto_kem_dec)(ss2, ct, sk)) return 5;
    unsigned char bad[FN(_CRYPTO_CIPHERTEXTBYTES)], ss3[FN(_CRYPTO_BYTES)];
    memcpy(bad, ct, sizeof bad); bad[0] ^= 1;
    FN(_crypto_kem_dec)(ss3, bad, sk);
    put(pk, FN(_CRYPTO_PUBLICKEYBYTES)); put(sk, FN(_CRYPTO_SECRETKEYBYTES));
    put(ct, sizeof ct); put(ss, sizeof ss); put(ss2, sizeof ss2); put(ss3, sizeof ss3);
    return 0;
}
