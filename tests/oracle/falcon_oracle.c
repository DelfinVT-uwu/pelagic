/* Differential oracle for Falcon: drives the Falcon team's round 3 reference
   code as packaged by the reference (MIT, the reference sources) with
   caller-supplied randomness. One binary per degree, chosen with -DLOGN=9 or
   -DLOGN=10 (see tests/oracle/build_falcon_oracle.sh).

     falcon_oracle keygen <hex seed48>
     falcon_oracle sign <hex sk> <hex nonce40||seed48> <hex message>
     falcon_oracle verify <hex pk> <hex signature> <hex message>   prints 1 or 0
     falcon_oracle expm <x as hex uint64> <ccs as hex uint64>      fpr_expm_p63
     falcon_oracle fp <op> <logn> <array>...   polynomial operation on arrays of
                                               binary64 words, 16 hex digits each;
                                               prints one line per output array */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "inner.h"

#if LOGN == 9
#define N(x) PQCLEAN_FALCON512_CLEAN_##x
#define PKB PQCLEAN_FALCON512_CLEAN_CRYPTO_PUBLICKEYBYTES
#define SKB PQCLEAN_FALCON512_CLEAN_CRYPTO_SECRETKEYBYTES
#define SGB PQCLEAN_FALCON512_CLEAN_CRYPTO_BYTES
#else
#define N(x) PQCLEAN_FALCON1024_CLEAN_##x
#define PKB PQCLEAN_FALCON1024_CLEAN_CRYPTO_PUBLICKEYBYTES
#define SKB PQCLEAN_FALCON1024_CLEAN_CRYPTO_SECRETKEYBYTES
#define SGB PQCLEAN_FALCON1024_CLEAN_CRYPTO_BYTES
#endif

static unsigned char fixed[256];
static size_t fixed_len, fixed_pos;

int PQCLEAN_randombytes(uint8_t *out, size_t n) {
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

static size_t unhex_words(const char *s, fpr *out) {
  size_t n = strlen(s) / 16;
  for (size_t i = 0; i < n; i++) {
    char tmp[17];
    memcpy(tmp, s + 16 * i, 16);
    tmp[16] = 0;
    out[i] = strtoull(tmp, 0, 16);
  }
  return n;
}

static void print_words(const fpr *a, size_t n) {
  for (size_t i = 0; i < n; i++) printf("%016llx", (unsigned long long)a[i]);
  printf("\n");
}

static int fp_op(int argc, char **argv) {
  const char *op = argv[2];
  unsigned logn = (unsigned)atoi(argv[3]);
  size_t n = (size_t)1 << logn, hn = n >> 1;
  fpr v[4][1024];
  fpr out0[1024], out1[1024];
  memset(v, 0, sizeof v);
  for (int i = 4; i < argc && i - 4 < 4; i++) unhex_words(argv[i], v[i - 4]);
  if (!strcmp(op, "fft")) { N(FFT)(v[0], logn); print_words(v[0], n); }
  else if (!strcmp(op, "ifft")) { N(iFFT)(v[0], logn); print_words(v[0], n); }
  else if (!strcmp(op, "mul")) { N(poly_mul_fft)(v[0], v[1], logn); print_words(v[0], n); }
  else if (!strcmp(op, "muladj")) { N(poly_muladj_fft)(v[0], v[1], logn); print_words(v[0], n); }
  else if (!strcmp(op, "mulselfadj")) { N(poly_mulselfadj_fft)(v[0], logn); print_words(v[0], n); }
  else if (!strcmp(op, "div")) { N(poly_div_fft)(v[0], v[1], logn); print_words(v[0], n); }
  else if (!strcmp(op, "invnorm2")) { N(poly_invnorm2_fft)(out0, v[0], v[1], logn); print_words(out0, hn); }
  else if (!strcmp(op, "addmuladj")) { N(poly_add_muladj_fft)(out0, v[0], v[1], v[2], v[3], logn); print_words(out0, n); }
  else if (!strcmp(op, "mulautoadj")) { N(poly_mul_autoadj_fft)(v[0], v[1], logn); print_words(v[0], n); }
  else if (!strcmp(op, "divautoadj")) { N(poly_div_autoadj_fft)(v[0], v[1], logn); print_words(v[0], n); }
  else if (!strcmp(op, "ldl")) { N(poly_LDL_fft)(v[0], v[1], v[2], logn); print_words(v[1], n); print_words(v[2], n); }
  else if (!strcmp(op, "ldlmv")) { N(poly_LDLmv_fft)(out0, out1, v[0], v[1], v[2], logn); print_words(out0, n); print_words(out1, n); }
  else if (!strcmp(op, "split")) { N(poly_split_fft)(out0, out1, v[0], logn); print_words(out0, hn); print_words(out1, hn); }
  else if (!strcmp(op, "merge")) { N(poly_merge_fft)(out0, v[0], v[1], logn); print_words(out0, n); }
  else return 2;
  return 0;
}

int main(int argc, char **argv) {
  if (argc < 3) return 2;
  size_t msize = strlen(argv[argc - 1]) / 2 + 16;
  unsigned char pk[PKB], sk[SKB], sig[SGB + 16];
  unsigned char *msg = calloc(msize, 1);
  if (!strcmp(argv[1], "keygen") && argc == 3) {
    fixed_len = unhex(argv[2], fixed);
    if (N(crypto_sign_keypair)(pk, sk)) return 1;
    print("pk", pk, PKB);
    print("sk", sk, SKB);
  } else if (!strcmp(argv[1], "sign") && argc == 5) {
    unhex(argv[2], sk);
    fixed_len = unhex(argv[3], fixed);
    size_t mlen = unhex(argv[4], msg), siglen = 0;
    if (N(crypto_sign_signature)(sig, &siglen, msg, mlen, sk)) return 1;
    print("sig", sig, siglen);
  } else if (!strcmp(argv[1], "verify") && argc == 5) {
    unhex(argv[2], pk);
    unsigned char *s = calloc(strlen(argv[3]) / 2 + 16, 1);
    size_t slen = unhex(argv[3], s), mlen = unhex(argv[4], msg);
    printf("%d\n", N(crypto_sign_verify)(s, slen, msg, mlen, pk) == 0);
  } else if (!strcmp(argv[1], "fp") && argc >= 5) {
    return fp_op(argc, argv);
  } else if (!strcmp(argv[1], "expm") && argc == 4) {
    printf("%016llx\n", (unsigned long long)N(fpr_expm_p63)(strtoull(argv[2], 0, 16), strtoull(argv[3], 0, 16)));
  } else {
    return 2;
  }
  return 0;
}
