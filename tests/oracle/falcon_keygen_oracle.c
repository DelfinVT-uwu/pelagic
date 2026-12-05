/* Exposes the internals of the Falcon reference key generation (keygen.c from
   the reference, MIT) so that the Nim port can be compared step by step on inputs the
   full key generation would rarely produce. The file is compiled together with
   the reference's keygen.c (included below); see build_falcon_oracle.sh.

     falcon_keygen_oracle ntt <logn> <prime index> <hex uint32 words>
     falcon_keygen_oracle bezout <len> <hex x> <hex y>
     falcon_keygen_oracle crt <xlen> <num> <normalize> <hex residues>
     falcon_keygen_oracle makefg <logn> <depth> <out_ntt> <hex f int8> <hex g int8>
     falcon_keygen_oracle deepest <logn> <hex f> <hex g>
     falcon_keygen_oracle intermediate <logn> <depth> <hex f> <hex g> <hex Fd||Gd words>
     falcon_keygen_oracle depth1 <logn> <hex f> <hex g> <hex Fd||Gd words>
     falcon_keygen_oracle depth0 <logn> <hex f> <hex g> <hex F||G words at depth 1>
     falcon_keygen_oracle solve <logn> <hex f> <hex g>
     falcon_keygen_oracle gauss <logn> <hex seed> <count> */
#include "keygen.c"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t unhex_words(const char *s, uint32_t *out) {
  size_t n = strlen(s) / 8;
  for (size_t i = 0; i < n; i++) {
    char t[9];
    memcpy(t, s + 8 * i, 8);
    t[8] = 0;
    out[i] = (uint32_t)strtoul(t, 0, 16);
  }
  return n;
}

static size_t unhex_bytes(const char *s, uint8_t *out) {
  size_t n = strlen(s) / 2;
  for (size_t i = 0; i < n; i++) {
    unsigned v;
    sscanf(s + 2 * i, "%2x", &v);
    out[i] = (uint8_t)v;
  }
  return n;
}

static void print_words(const uint32_t *a, size_t n) {
  for (size_t i = 0; i < n; i++) printf("%08x", a[i]);
  printf("\n");
}

int main(int argc, char **argv) {
  if (argc < 3) return 2;
  const char *op = argv[1];
  static uint32_t tmp[1 << 20], a[1 << 17], b[1 << 17], c[1 << 17];
  static uint8_t f[1024], g[1024], F[1024], G[1024];
  if (!strcmp(op, "ntt")) {
    unsigned logn = (unsigned)atoi(argv[2]);
    size_t pi = (size_t)atoi(argv[3]), n = (size_t)1 << logn;
    unhex_words(argv[4], a);
    uint32_t p = PRIMES[pi].p, p0i = modp_ninv31(p);
    modp_mkgm2(b, c, logn, PRIMES[pi].g, p, p0i);
    print_words(b, n);
    print_words(c, n);
    modp_NTT2(a, b, logn, p, p0i);
    print_words(a, n);
    modp_iNTT2(a, c, logn, p, p0i);
    print_words(a, n);
  } else if (!strcmp(op, "bezout")) {
    size_t len = (size_t)atoi(argv[2]);
    unhex_words(argv[3], a);
    unhex_words(argv[4], b);
    int ok = zint_bezout(c, c + len, a, b, len, tmp);
    printf("%d\n", ok);
    print_words(c, len);
    print_words(c + len, len);
  } else if (!strcmp(op, "crt")) {
    size_t xlen = (size_t)atoi(argv[2]), num = (size_t)atoi(argv[3]);
    int norm = atoi(argv[4]);
    unhex_words(argv[5], a);
    zint_rebuild_CRT(a, xlen, xlen, num, PRIMES, norm, tmp);
    print_words(a, xlen * num);
  } else if (!strcmp(op, "makefg")) {
    unsigned logn = (unsigned)atoi(argv[2]), depth = (unsigned)atoi(argv[3]);
    int out_ntt = atoi(argv[4]);
    unhex_bytes(argv[5], f);
    unhex_bytes(argv[6], g);
    make_fg(tmp, (int8_t *)f, (int8_t *)g, logn, depth, out_ntt);
    size_t nd = (size_t)1 << (logn - depth);
    print_words(tmp, 2 * nd * MAX_BL_SMALL[depth]);
  } else if (!strcmp(op, "deepest")) {
    unsigned logn = (unsigned)atoi(argv[2]);
    unhex_bytes(argv[3], f);
    unhex_bytes(argv[4], g);
    int ok = solve_NTRU_deepest(logn, (int8_t *)f, (int8_t *)g, tmp);
    printf("%d\n", ok);
    print_words(tmp, 2 * MAX_BL_SMALL[logn]);
  } else if (!strcmp(op, "intermediate") || !strcmp(op, "depth1") || !strcmp(op, "depth0")) {
    unsigned logn = (unsigned)atoi(argv[2]);
    unsigned depth = !strcmp(op, "intermediate") ? (unsigned)atoi(argv[3]) : (!strcmp(op, "depth1") ? 1 : 0);
    int arg = !strcmp(op, "intermediate") ? 4 : 3;
    unhex_bytes(argv[arg], f);
    unhex_bytes(argv[arg + 1], g);
    size_t nw = unhex_words(argv[arg + 2], tmp);
    (void)nw;
    int ok;
    size_t outn;
    if (!strcmp(op, "intermediate")) {
      ok = solve_NTRU_intermediate(logn, (int8_t *)f, (int8_t *)g, depth, tmp);
      outn = 2 * ((size_t)1 << (logn - depth)) * MAX_BL_SMALL[depth];
    } else if (!strcmp(op, "depth1")) {
      ok = solve_NTRU_binary_depth1(logn, (int8_t *)f, (int8_t *)g, tmp);
      outn = 2 * ((size_t)1 << (logn - 1));
    } else {
      ok = solve_NTRU_binary_depth0(logn, (int8_t *)f, (int8_t *)g, tmp);
      outn = 2 * ((size_t)1 << logn);
    }
    printf("%d\n", ok);
    print_words(tmp, ok ? outn : 0);
  } else if (!strcmp(op, "solve")) {
    unsigned logn = (unsigned)atoi(argv[2]);
    size_t n = (size_t)1 << logn;
    unhex_bytes(argv[3], f);
    unhex_bytes(argv[4], g);
    int lim = (1 << (PQCLEAN_FALCON512_CLEAN_max_FG_bits[logn] - 1)) - 1;
    int ok = solve_NTRU(logn, (int8_t *)F, (int8_t *)G, (int8_t *)f, (int8_t *)g, lim, tmp);
    printf("%d\n", ok);
    for (size_t i = 0; i < n; i++) printf("%02x", F[i]);
    printf("\n");
    for (size_t i = 0; i < n; i++) printf("%02x", G[i]);
    printf("\n");
  } else if (!strcmp(op, "gauss")) {
    unsigned logn = (unsigned)atoi(argv[2]);
    uint8_t seed[64];
    size_t sl = unhex_bytes(argv[3], seed);
    int count = atoi(argv[4]);
    inner_shake256_context rng;
    inner_shake256_init(&rng);
    inner_shake256_inject(&rng, seed, sl);
    inner_shake256_flip(&rng);
    for (int i = 0; i < count; i++) printf("%d ", mkgauss(&rng, logn));
    printf("\n");
  } else {
    return 2;
  }
  return 0;
}
