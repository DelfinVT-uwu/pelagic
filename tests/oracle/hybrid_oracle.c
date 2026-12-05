/* Test oracle: X25519MLKEM768 through OpenSSL's EVP API, with keys and
   ciphertexts as hex on the command line.
     keygen                    prints priv= and pub=
     encap <pub>               prints ct= and ss=
     decap <priv> <ct>         prints ss=
   Build: cc hybrid_oracle.c -o hybrid_oracle -lcrypto */
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print(const char *label, const unsigned char *b, size_t n) {
  printf("%s=", label);
  for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
  printf("\n");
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

int main(int argc, char **argv) {
  static unsigned char a[8192], b[8192], c[8192];
  if (argc >= 2 && !strcmp(argv[1], "keygen")) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "X25519MLKEM768", NULL);
    EVP_PKEY *k = NULL;
    size_t pl = sizeof a, vl = sizeof b;
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_keygen(ctx, &k) <= 0) return 1;
    if (EVP_PKEY_get_raw_public_key(k, a, &pl) <= 0 || EVP_PKEY_get_raw_private_key(k, b, &vl) <= 0) return 1;
    print("priv", b, vl);
    print("pub", a, pl);
    return 0;
  }
  if (argc == 3 && !strcmp(argv[1], "encap")) {
    size_t n = unhex(argv[2], a), cl = sizeof b, sl = sizeof c;
    EVP_PKEY *k = EVP_PKEY_new_raw_public_key_ex(NULL, "X25519MLKEM768", NULL, a, n);
    if (!k) return 1;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
    if (!ctx || EVP_PKEY_encapsulate_init(ctx, NULL) <= 0 ||
        EVP_PKEY_encapsulate(ctx, b, &cl, c, &sl) <= 0) return 1;
    print("ct", b, cl);
    print("ss", c, sl);
    return 0;
  }
  if (argc == 4 && !strcmp(argv[1], "decap")) {
    size_t n = unhex(argv[2], a), cl = unhex(argv[3], b), sl = sizeof c;
    EVP_PKEY *k = EVP_PKEY_new_raw_private_key_ex(NULL, "X25519MLKEM768", NULL, a, n);
    if (!k) return 1;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
    if (!ctx || EVP_PKEY_decapsulate_init(ctx, NULL) <= 0 ||
        EVP_PKEY_decapsulate(ctx, c, &sl, b, cl) <= 0) return 1;
    print("ss", c, sl);
    return 0;
  }
  return 2;
}
