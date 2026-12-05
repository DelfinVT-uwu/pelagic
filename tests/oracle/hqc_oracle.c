/* Differential oracle for HQC: drives the HQC team's reference implementation
   (release v5.1.0) with
   caller-supplied randomness and exposes its internal decoders, so that the
   Nim implementation can be compared on inputs the official known-answer
   files never contain: invalid ciphertexts, words beyond the decoding
   capacity, arbitrary polynomials.

   One binary per parameter set; the set is chosen at build time by the include
   paths (see tests/oracle/build_hqc_oracle.sh).

     hqc_oracle keygen <hex seed32>
     hqc_oracle encaps <hex pk> <hex m||salt>
     hqc_oracle decaps <hex sk> <hex ct>
     hqc_oracle rs <hex n1 bytes>            Reed-Solomon decode
     hqc_oracle rm <hex n1*n2/8 bytes>       Reed-Muller decode
     hqc_oracle mul <hex a> <hex b>          product modulo x^n - 1, words as LE bytes */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "hqc-kem.h"
#include "parameters.h"
#include "reed_solomon.h"
#include "reed_muller.h"
#include "gf2x.h"

static unsigned char fixed[256];
static size_t fixed_len, fixed_pos;

int randombytes(uint8_t *out, size_t n) {
  if (fixed_pos + n > fixed_len) return 1;
  memcpy(out, fixed + fixed_pos, n);
  fixed_pos += n;
  return 0;
}

static size_t unhex(const char *s, unsigned char *out) {
  size_t n = strlen(s) / 2;
  for (size_t i = 0; i < n; i++) {
    unsigned v;
    sscanf(s + 2 * i, "%2x", &v);
    out[i] = (unsigned char)v;
  }
  return n;
}

static void print(const char *label, const unsigned char *b, size_t n) {
  printf("%s=", label);
  for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
  printf("\n");
}

int main(int argc, char **argv) {
  if (argc < 3) return 2;
  size_t big = 2 * (VEC_N_SIZE_BYTES + VEC_N1N2_SIZE_BYTES + 64) + 4096;
  unsigned char *a = calloc(big, 1), *b = calloc(big, 1), *c = calloc(big, 1);
  if (!strcmp(argv[1], "keygen") && argc == 3) {
    fixed_len = unhex(argv[2], fixed);
    if (hqc_kem_keygen(a, b)) return 1;
    print("pk", a, CRYPTO_PUBLICKEYBYTES);
    print("sk", b, CRYPTO_SECRETKEYBYTES);
  } else if (!strcmp(argv[1], "encaps") && argc == 4) {
    unhex(argv[2], c);
    fixed_len = unhex(argv[3], fixed);
    if (hqc_kem_encaps(b, a, c)) return 1;
    print("ct", a, CRYPTO_CIPHERTEXTBYTES);
    print("ss", b, CRYPTO_BYTES);
  } else if (!strcmp(argv[1], "decaps") && argc == 4) {
    unhex(argv[2], b);
    unhex(argv[3], c);
    if (hqc_kem_decaps(a, b, c)) return 1;
    print("ss", a, CRYPTO_BYTES);
  } else if (!strcmp(argv[1], "rs") && argc == 3) {
    uint64_t cdw[VEC_N1_SIZE_64 + 8] = {0}, msg[VEC_N1_SIZE_64 + 8] = {0};
    unhex(argv[2], (unsigned char *)cdw);
    reed_solomon_decode(msg, cdw);
    print("msg", (unsigned char *)msg, PARAM_K);
  } else if (!strcmp(argv[1], "rm") && argc == 3) {
    uint64_t cdw[VEC_N1N2_SIZE_64 + 8] = {0}, msg[VEC_N1_SIZE_64 + 8] = {0};
    unhex(argv[2], (unsigned char *)cdw);
    reed_muller_decode(msg, cdw);
    print("msg", (unsigned char *)msg, PARAM_N1);
  } else if (!strcmp(argv[1], "mul") && argc == 4) {
    uint64_t x[VEC_N_SIZE_64] = {0}, y[VEC_N_SIZE_64] = {0}, z[VEC_N_SIZE_64] = {0};
    unhex(argv[2], (unsigned char *)x);
    unhex(argv[3], (unsigned char *)y);
    vect_mul(z, x, y);
    print("prod", (unsigned char *)z, VEC_N_SIZE_BYTES);
  } else {
    return 2;
  }
  return 0;
}
