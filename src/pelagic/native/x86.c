/* Optional x86-64 fast paths for pelagic, written as GCC/Clang inline
   assembly. Compiled only with -d:pelagicSimd. The Nim implementations stay
   the reference: every routine here is checked against them in the tests, and
   the caller picks a routine only after pelagic_cpu_features() reports the
   instructions it needs. */

#include <stddef.h>
#include <string.h>

typedef long long v2 __attribute__((vector_size(16)));
typedef long long v2u __attribute__((vector_size(16), aligned(1), may_alias));

#define FEAT_AES    1
#define FEAT_PCLMUL 2
#define FEAT_SSSE3  4
#define FEAT_SSE41  8
#define FEAT_SHA    16
#define FEAT_AVX2   32
#define FEAT_BMI    64
#define FEAT_VAES   128
#define FEAT_VPCLMUL 256

int pelagic_cpu_features(void) {
    unsigned a, b, c, d, f = 0, maxleaf;
    __asm__ volatile("cpuid" : "=a"(maxleaf), "=b"(b), "=c"(c), "=d"(d) : "a"(0), "c"(0));
    if (maxleaf < 1) return 0;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1), "c"(0));
    if (c & (1u << 25)) f |= FEAT_AES;
    if (c & (1u << 1)) f |= FEAT_PCLMUL;
    if (c & (1u << 9)) f |= FEAT_SSSE3;
    if (c & (1u << 19)) f |= FEAT_SSE41;
    int osxsave = (c >> 27) & 1;
    int avx = (c >> 28) & 1;
    if (maxleaf >= 7) {
        __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(7), "c"(0));
        if (b & (1u << 29)) f |= FEAT_SHA;
        if ((b & (1u << 3)) && (b & (1u << 8))) f |= FEAT_BMI;
        if ((b & (1u << 5)) && osxsave && avx) {
            unsigned xlo, xhi;
            __asm__ volatile("xgetbv" : "=a"(xlo), "=d"(xhi) : "c"(0));
            if ((xlo & 6) == 6) f |= FEAT_AVX2;
        }
        if ((c & (1u << 9)) && (f & FEAT_AVX2)) f |= FEAT_VAES;
        if ((c & (1u << 10)) && (f & FEAT_AVX2)) f |= FEAT_VPCLMUL;
    }
    return (int)f;
}

#define LOAD(p) ((v2)(*(const v2u *)(p)))
#define STORE(p, v) (*(v2u *)(p) = (v))

#define AESENC(a, k) __asm__("aesenc %1, %0" : "+x"(a) : "x"(k))
#define AESENCLAST(a, k) __asm__("aesenclast %1, %0" : "+x"(a) : "x"(k))

/* CTR mode: out = in xor E(iv || be32(counter + i)), for len bytes. rk holds
   nr + 1 round keys of 16 bytes. */
void pelagic_aes_ctr(const unsigned char *rk, int nr, const unsigned char *iv12,
                     unsigned int counter, const unsigned char *in, unsigned char *out, size_t len) {
    v2 key[15];
    for (int i = 0; i <= nr; i++) key[i] = LOAD(rk + 16 * i);
    typedef unsigned int v4u __attribute__((vector_size(16)));
    unsigned int iv0, iv1, iv2;
    memcpy(&iv0, iv12, 4); memcpy(&iv1, iv12 + 4, 4); memcpy(&iv2, iv12 + 8, 4);
    while (len >= 128) {
        v2 s0, s1, s2, s3, s4, s5, s6, s7;
        v4u c0 = {iv0, iv1, iv2, __builtin_bswap32(counter)};
        v4u c1 = {iv0, iv1, iv2, __builtin_bswap32(counter + 1)};
        v4u c2 = {iv0, iv1, iv2, __builtin_bswap32(counter + 2)};
        v4u c3 = {iv0, iv1, iv2, __builtin_bswap32(counter + 3)};
        v4u c4 = {iv0, iv1, iv2, __builtin_bswap32(counter + 4)};
        v4u c5 = {iv0, iv1, iv2, __builtin_bswap32(counter + 5)};
        v4u c6 = {iv0, iv1, iv2, __builtin_bswap32(counter + 6)};
        v4u c7 = {iv0, iv1, iv2, __builtin_bswap32(counter + 7)};
        v2 k0 = key[0];
        s0 = (v2)c0 ^ k0; s1 = (v2)c1 ^ k0; s2 = (v2)c2 ^ k0; s3 = (v2)c3 ^ k0;
        s4 = (v2)c4 ^ k0; s5 = (v2)c5 ^ k0; s6 = (v2)c6 ^ k0; s7 = (v2)c7 ^ k0;
        for (int r = 1; r < nr; r++) {
            v2 k = key[r];
            AESENC(s0, k); AESENC(s1, k); AESENC(s2, k); AESENC(s3, k);
            AESENC(s4, k); AESENC(s5, k); AESENC(s6, k); AESENC(s7, k);
        }
        v2 k = key[nr];
        AESENCLAST(s0, k); AESENCLAST(s1, k); AESENCLAST(s2, k); AESENCLAST(s3, k);
        AESENCLAST(s4, k); AESENCLAST(s5, k); AESENCLAST(s6, k); AESENCLAST(s7, k);
        STORE(out, s0 ^ LOAD(in)); STORE(out + 16, s1 ^ LOAD(in + 16));
        STORE(out + 32, s2 ^ LOAD(in + 32)); STORE(out + 48, s3 ^ LOAD(in + 48));
        STORE(out + 64, s4 ^ LOAD(in + 64)); STORE(out + 80, s5 ^ LOAD(in + 80));
        STORE(out + 96, s6 ^ LOAD(in + 96)); STORE(out + 112, s7 ^ LOAD(in + 112));
        in += 128; out += 128; len -= 128; counter += 8;
    }
    while (len > 0) {
        v4u c = {iv0, iv1, iv2, __builtin_bswap32(counter)};
        v2 s = (v2)c ^ key[0];
        for (int r = 1; r < nr; r++) { v2 k = key[r]; AESENC(s, k); }
        v2 k = key[nr];
        AESENCLAST(s, k);
        unsigned char ks[16] __attribute__((aligned(16)));
        STORE(ks, s);
        size_t n = len < 16 ? len : 16;
        for (size_t i = 0; i < n; i++) out[i] = in[i] ^ ks[i];
        in += n; out += n; len -= n; counter++;
    }
}

/* One block, ECB. */
void pelagic_aes_block(const unsigned char *rk, int nr, const unsigned char *in, unsigned char *out) {
    v2 s = LOAD(in) ^ LOAD(rk);
    for (int r = 1; r < nr; r++) { v2 k = LOAD(rk + 16 * r); AESENC(s, k); }
    v2 k = LOAD(rk + 16 * nr);
    AESENCLAST(s, k);
    STORE(out, s);
}

/* GHASH with PCLMULQDQ. Blocks are byte-reversed so that the GCM bit order
   becomes the natural one for carry-less multiplication; each product is the
   64x64 schoolbook form followed by a shift left by one and the reduction by
   x^128 + x^7 + x^2 + x + 1. */
#define CLMUL(r, a, b, imm) do { (r) = (a); __asm__("pclmulqdq %2, %1, %0" : "+x"(r) : "x"(b), "i"(imm)); } while (0)
#define PSLLDQ(x, n) __asm__("pslldq %1, %0" : "+x"(x) : "i"(n))
#define PSRLDQ(x, n) __asm__("psrldq %1, %0" : "+x"(x) : "i"(n))
#define PSLLD(x, n) __asm__("pslld %1, %0" : "+x"(x) : "i"(n))
#define PSRLD(x, n) __asm__("psrld %1, %0" : "+x"(x) : "i"(n))
#define PSHUFB(x, m) __asm__("pshufb %1, %0" : "+x"(x) : "x"(m))

static const unsigned char bswap_mask[16] __attribute__((aligned(16))) =
    {15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0};

static inline void mul_acc(v2 a, v2 h, v2 *lo, v2 *mid, v2 *hi) {
    v2 c0, c1, c2, c3;
    CLMUL(c0, a, h, 0x00);
    CLMUL(c1, a, h, 0x10);
    CLMUL(c2, a, h, 0x01);
    CLMUL(c3, a, h, 0x11);
    *lo ^= c0;
    *mid ^= c1 ^ c2;
    *hi ^= c3;
}

static inline v2 reduce(v2 lo, v2 mid, v2 hi) {
    v2 t = mid, u = mid;
    PSLLDQ(t, 8);
    PSRLDQ(u, 8);
    lo ^= t;
    hi ^= u;
    v2 a = lo, b = hi;
    PSRLD(a, 31);
    PSRLD(b, 31);
    PSLLD(lo, 1);
    PSLLD(hi, 1);
    v2 c = a;
    PSRLDQ(c, 12);
    PSLLDQ(b, 4);
    PSLLDQ(a, 4);
    lo |= a;
    hi |= b;
    hi |= c;
    v2 x = lo, y = lo, z = lo;
    PSLLD(x, 31);
    PSLLD(y, 30);
    PSLLD(z, 25);
    x ^= y;
    x ^= z;
    y = x;
    PSRLDQ(y, 4);
    PSLLDQ(x, 12);
    lo ^= x;
    v2 p = lo, q = lo, r = lo;
    PSRLD(p, 1);
    PSRLD(q, 2);
    PSRLD(r, 7);
    p ^= q;
    p ^= r;
    p ^= y;
    lo ^= p;
    return hi ^ lo;
}

static inline v2 gfmul(v2 a, v2 h) {
    v2 lo = {0, 0}, mid = {0, 0}, hi = {0, 0};
    mul_acc(a, h, &lo, &mid, &hi);
    return reduce(lo, mid, hi);
}

/* htab receives H, H^2 ... H^8 in the reversed form the kernels use. */
void pelagic_ghash_init(const unsigned char *h, unsigned char *htab) {
    v2 m = LOAD(bswap_mask);
    v2 h1 = LOAD(h);
    PSHUFB(h1, m);
    v2 p = h1;
    STORE(htab, h1);
    for (int i = 1; i < 8; i++) {
        p = gfmul(p, h1);
        STORE(htab + 16 * i, p);
    }
}

/* y = ghash step over nblocks full 16-byte blocks. y and data are in the
   ordinary GCM byte order. */
void pelagic_ghash_blocks(unsigned char *y, const unsigned char *htab, const unsigned char *data, size_t nblocks) {
    v2 m = LOAD(bswap_mask);
    v2 h1 = LOAD(htab), h2 = LOAD(htab + 16), h3 = LOAD(htab + 32), h4 = LOAD(htab + 48);
    v2 acc = LOAD(y);
    PSHUFB(acc, m);
    while (nblocks >= 4) {
        v2 x0 = LOAD(data), x1 = LOAD(data + 16), x2 = LOAD(data + 32), x3 = LOAD(data + 48);
        PSHUFB(x0, m); PSHUFB(x1, m); PSHUFB(x2, m); PSHUFB(x3, m);
        x0 ^= acc;
        v2 lo = {0, 0}, mid = {0, 0}, hi = {0, 0};
        mul_acc(x0, h4, &lo, &mid, &hi);
        mul_acc(x1, h3, &lo, &mid, &hi);
        mul_acc(x2, h2, &lo, &mid, &hi);
        mul_acc(x3, h1, &lo, &mid, &hi);
        acc = reduce(lo, mid, hi);
        data += 64;
        nblocks -= 4;
    }
    while (nblocks > 0) {
        v2 x = LOAD(data);
        PSHUFB(x, m);
        acc = gfmul(x ^ acc, h1);
        data += 16;
        nblocks--;
    }
    PSHUFB(acc, m);
    STORE(y, acc);
}

/* SHA-256 with the SHA extensions: state is a b c d e f g h, data is nblocks
   whole 64-byte blocks. */
static const unsigned int K256[64] __attribute__((aligned(16))) = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

static const unsigned char sha_bswap32[16] __attribute__((aligned(16))) =
    {3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12};

#define SHA256RNDS2(s1, s0, m) __asm__("sha256rnds2 %2, %1, %0" : "+x"(s1) : "x"(s0), "Yz"(m))
#define SHA256MSG1(a, b) __asm__("sha256msg1 %1, %0" : "+x"(a) : "x"(b))
#define SHA256MSG2(a, b) __asm__("sha256msg2 %1, %0" : "+x"(a) : "x"(b))
#define PALIGNR(a, b, n) __asm__("palignr %2, %1, %0" : "+x"(a) : "x"(b), "i"(n))
#define PSHUFD(r, a, imm) __asm__("pshufd %2, %1, %0" : "=x"(r) : "x"(a), "i"(imm))
#define PBLENDW(a, b, imm) __asm__("pblendw %2, %1, %0" : "+x"(a) : "x"(b), "i"(imm))

void pelagic_sha256_blocks(unsigned int *state, const unsigned char *data, size_t nblocks) {
    v2 mask = LOAD(sha_bswap32);
    v2 tmp, s0, s1;
    tmp = LOAD(state);
    s1 = LOAD(state + 4);
    v2 t;
    PSHUFD(t, tmp, 0xB1);
    PSHUFD(s1, s1, 0x1B);
    s0 = t;
    PALIGNR(s0, s1, 8);
    PBLENDW(s1, t, 0xF0);
    while (nblocks--) {
        v2 save0 = s0, save1 = s1;
        v2 w[4];
        for (int i = 0; i < 4; i++) {
            w[i] = LOAD(data + 16 * i);
            PSHUFB(w[i], mask);
        }
#pragma GCC unroll 16
        for (int j = 0; j < 16; j++) {
            if (j >= 4) {
                v2 a = w[j & 3], b = w[(j + 1) & 3];
                SHA256MSG1(a, b);
                v2 c = w[(j + 3) & 3], d = w[(j + 2) & 3];
                v2 e = c;
                PALIGNR(e, d, 4);
                a = (v2)((__attribute__((vector_size(16))) int)a + (__attribute__((vector_size(16))) int)e);
                SHA256MSG2(a, c);
                w[j & 3] = a;
            }
            v2 m = (v2)((__attribute__((vector_size(16))) int)w[j & 3] + (__attribute__((vector_size(16))) int)LOAD(K256 + 4 * j));
            SHA256RNDS2(s1, s0, m);
            v2 m2;
            PSHUFD(m2, m, 0x0E);
            SHA256RNDS2(s0, s1, m2);
        }
        s0 = (v2)((__attribute__((vector_size(16))) int)s0 + (__attribute__((vector_size(16))) int)save0);
        s1 = (v2)((__attribute__((vector_size(16))) int)s1 + (__attribute__((vector_size(16))) int)save1);
        data += 64;
    }
    PSHUFD(t, s0, 0x1B);
    PSHUFD(s1, s1, 0xB1);
    s0 = t;
    PBLENDW(s0, s1, 0xF0);
    PALIGNR(s1, t, 8);
    STORE(state, s0);
    STORE(state + 4, s1);
}

/* ChaCha20, eight blocks per pass in 256-bit vectors (one block per lane).
   `state` is the 16-word input state; word 12 is the block counter of the first
   block. Processes the largest multiple of 512 bytes that fits in len and
   returns the number of bytes done. The vector code uses GCC/Clang vector
   types; the compiler is told to target AVX2 for this function only. */
typedef unsigned int v8u __attribute__((vector_size(32)));
typedef unsigned int v8uu __attribute__((vector_size(32), aligned(4), may_alias));

#ifdef __clang__
#define SHUF2(a, b, ...) __builtin_shufflevector(a, b, __VA_ARGS__)
#else
#define SHUF2(a, b, ...) __builtin_shuffle(a, b, (v8u){__VA_ARGS__})
#endif
#define ROTL8(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define QR8(a, b, c, d) \
    a += b; d ^= a; d = ROTL8(d, 16); \
    c += d; b ^= c; b = ROTL8(b, 12); \
    a += b; d ^= a; d = ROTL8(d, 8); \
    c += d; b ^= c; b = ROTL8(b, 7)

__attribute__((target("avx2")))
size_t pelagic_chacha20_avx2(const unsigned int *state, const unsigned char *in, unsigned char *out, size_t len) {
    size_t done = 0;
    unsigned int counter = state[12];
    const v8u lane = {0, 1, 2, 3, 4, 5, 6, 7};
    while (len - done >= 512) {
        v8u x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15;
        x0 = (v8u){} + state[0]; x1 = (v8u){} + state[1]; x2 = (v8u){} + state[2]; x3 = (v8u){} + state[3];
        x4 = (v8u){} + state[4]; x5 = (v8u){} + state[5]; x6 = (v8u){} + state[6]; x7 = (v8u){} + state[7];
        x8 = (v8u){} + state[8]; x9 = (v8u){} + state[9]; x10 = (v8u){} + state[10]; x11 = (v8u){} + state[11];
        x12 = (v8u){} + counter + lane;
        x13 = (v8u){} + state[13]; x14 = (v8u){} + state[14]; x15 = (v8u){} + state[15];
        v8u c12 = x12;
        for (int i = 0; i < 10; i++) {
            QR8(x0, x4, x8, x12); QR8(x1, x5, x9, x13); QR8(x2, x6, x10, x14); QR8(x3, x7, x11, x15);
            QR8(x0, x5, x10, x15); QR8(x1, x6, x11, x12); QR8(x2, x7, x8, x13); QR8(x3, x4, x9, x14);
        }
        x0 += (v8u){} + state[0]; x1 += (v8u){} + state[1]; x2 += (v8u){} + state[2]; x3 += (v8u){} + state[3];
        x4 += (v8u){} + state[4]; x5 += (v8u){} + state[5]; x6 += (v8u){} + state[6]; x7 += (v8u){} + state[7];
        x8 += (v8u){} + state[8]; x9 += (v8u){} + state[9]; x10 += (v8u){} + state[10]; x11 += (v8u){} + state[11];
        x12 += c12;
        x13 += (v8u){} + state[13]; x14 += (v8u){} + state[14]; x15 += (v8u){} + state[15];
        v8u w[16] = {x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15};
        v8u r[4][4];
        for (int g = 0; g < 4; g++) {
            v8u a = w[4 * g], b = w[4 * g + 1], c = w[4 * g + 2], d = w[4 * g + 3];
            v8u t0 = SHUF2(a, b, 0, 8, 1, 9, 4, 12, 5, 13);
            v8u t1 = SHUF2(a, b, 2, 10, 3, 11, 6, 14, 7, 15);
            v8u t2 = SHUF2(c, d, 0, 8, 1, 9, 4, 12, 5, 13);
            v8u t3 = SHUF2(c, d, 2, 10, 3, 11, 6, 14, 7, 15);
            r[g][0] = SHUF2(t0, t2, 0, 1, 8, 9, 4, 5, 12, 13);
            r[g][1] = SHUF2(t0, t2, 2, 3, 10, 11, 6, 7, 14, 15);
            r[g][2] = SHUF2(t1, t3, 0, 1, 8, 9, 4, 5, 12, 13);
            r[g][3] = SHUF2(t1, t3, 2, 3, 10, 11, 6, 7, 14, 15);
        }
        for (int l = 0; l < 4; l++) {
            for (int h = 0; h < 2; h++) {
                v8u lowv = SHUF2(r[2 * h][l], r[2 * h + 1][l], 0, 1, 2, 3, 8, 9, 10, 11);
                v8u highv = SHUF2(r[2 * h][l], r[2 * h + 1][l], 4, 5, 6, 7, 12, 13, 14, 15);
                const unsigned char *ip = in + done + 64 * l + 32 * h;
                unsigned char *op = out + done + 64 * l + 32 * h;
                *(v8uu *)op = lowv ^ *(const v8uu *)ip;
                *(v8uu *)(op + 256) = highv ^ *(const v8uu *)(ip + 256);
            }
        }
        counter += 8;
        done += 512;
    }
    return done;
}

/* Poly1305 with 44/44/42-bit limbs and 128-bit products. Four blocks are absorbed at once with the powers r^4,
   r^3, r^2, r, so the four multiplications are independent:
   h = (h + m0) r^4 + m1 r^3 + m2 r^2 + m3 r.
   st: for k = 0..3 the limbs r0 r1 r2 s1 s2 of r^(k+1) (5 words each), then
   h0 h1 h2, then the 16-byte pad. */
typedef unsigned __int128 u128;
#define M44 0xfffffffffffULL
#define M42 0x3ffffffffffULL
#define POLY_H 20
#define POLY_PAD 23

static inline unsigned long long le64(const unsigned char *p) {
    unsigned long long v;
    memcpy(&v, p, 8);
    return v;
}

static inline void poly_mul(unsigned long long *o, const unsigned long long *a, const unsigned long long *r) {
    /* o = a * r mod 2^130 - 5, a and r in 44/44/42 limbs, r with s1 s2 at [3], [4] */
    u128 d0 = (u128)a[0] * r[0] + (u128)a[1] * r[4] + (u128)a[2] * r[3];
    u128 d1 = (u128)a[0] * r[1] + (u128)a[1] * r[0] + (u128)a[2] * r[4];
    u128 d2 = (u128)a[0] * r[2] + (u128)a[1] * r[1] + (u128)a[2] * r[0];
    unsigned long long c = (unsigned long long)(d0 >> 44);
    unsigned long long h0 = (unsigned long long)d0 & M44;
    d1 += c;
    c = (unsigned long long)(d1 >> 44);
    unsigned long long h1 = (unsigned long long)d1 & M44;
    d2 += c;
    c = (unsigned long long)(d2 >> 42);
    unsigned long long h2 = (unsigned long long)d2 & M42;
    h0 += c * 5;
    c = h0 >> 44;
    h0 &= M44;
    h1 += c;
    o[0] = h0; o[1] = h1; o[2] = h2;
}

void pelagic_poly1305_init(unsigned long long *st, const unsigned char *key) {
    unsigned long long t0 = le64(key), t1 = le64(key + 8);
    unsigned long long r[5];
    r[0] = t0 & 0xffc0fffffffULL;
    r[1] = ((t0 >> 44) | (t1 << 20)) & 0xfffffc0ffffULL;
    r[2] = (t1 >> 24) & 0x00ffffffc0fULL;
    r[3] = r[1] * 20;
    r[4] = r[2] * 20;
    for (int i = 0; i < 5; i++) st[i] = r[i];
    for (int k = 1; k < 4; k++) {
        unsigned long long *o = st + 5 * k;
        poly_mul(o, st + 5 * (k - 1), r);
        o[3] = o[1] * 20;
        o[4] = o[2] * 20;
    }
    st[POLY_H] = st[POLY_H + 1] = st[POLY_H + 2] = 0;
    st[POLY_PAD] = le64(key + 16);
    st[POLY_PAD + 1] = le64(key + 24);
}

static inline void poly_load(unsigned long long *x, const unsigned char *m, unsigned long long hb) {
    unsigned long long t0 = le64(m), t1 = le64(m + 8);
    x[0] = t0 & M44;
    x[1] = ((t0 >> 44) | (t1 << 20)) & M44;
    x[2] = ((t1 >> 24) & M42) | hb;
}

void pelagic_poly1305_blocks(unsigned long long *st, const unsigned char *m, size_t nblocks, unsigned long long hibit) {
    unsigned long long h[3] = {st[POLY_H], st[POLY_H + 1], st[POLY_H + 2]};
    unsigned long long hb = hibit << 40;
    while (nblocks >= 4) {
        unsigned long long x0[3], x1[3], x2[3], x3[3];
        poly_load(x0, m, hb); poly_load(x1, m + 16, hb); poly_load(x2, m + 32, hb); poly_load(x3, m + 48, hb);
        x0[0] += h[0]; x0[1] += h[1]; x0[2] += h[2];
        const unsigned long long *r4 = st + 15, *r3 = st + 10, *r2 = st + 5, *r1 = st;
        u128 d0 = (u128)x0[0] * r4[0] + (u128)x0[1] * r4[4] + (u128)x0[2] * r4[3]
                + (u128)x1[0] * r3[0] + (u128)x1[1] * r3[4] + (u128)x1[2] * r3[3]
                + (u128)x2[0] * r2[0] + (u128)x2[1] * r2[4] + (u128)x2[2] * r2[3]
                + (u128)x3[0] * r1[0] + (u128)x3[1] * r1[4] + (u128)x3[2] * r1[3];
        u128 d1 = (u128)x0[0] * r4[1] + (u128)x0[1] * r4[0] + (u128)x0[2] * r4[4]
                + (u128)x1[0] * r3[1] + (u128)x1[1] * r3[0] + (u128)x1[2] * r3[4]
                + (u128)x2[0] * r2[1] + (u128)x2[1] * r2[0] + (u128)x2[2] * r2[4]
                + (u128)x3[0] * r1[1] + (u128)x3[1] * r1[0] + (u128)x3[2] * r1[4];
        u128 d2 = (u128)x0[0] * r4[2] + (u128)x0[1] * r4[1] + (u128)x0[2] * r4[0]
                + (u128)x1[0] * r3[2] + (u128)x1[1] * r3[1] + (u128)x1[2] * r3[0]
                + (u128)x2[0] * r2[2] + (u128)x2[1] * r2[1] + (u128)x2[2] * r2[0]
                + (u128)x3[0] * r1[2] + (u128)x3[1] * r1[1] + (u128)x3[2] * r1[0];
        unsigned long long c = (unsigned long long)(d0 >> 44);
        h[0] = (unsigned long long)d0 & M44;
        d1 += c;
        c = (unsigned long long)(d1 >> 44);
        h[1] = (unsigned long long)d1 & M44;
        d2 += c;
        c = (unsigned long long)(d2 >> 42);
        h[2] = (unsigned long long)d2 & M42;
        h[0] += c * 5;
        c = h[0] >> 44;
        h[0] &= M44;
        h[1] += c;
        m += 64;
        nblocks -= 4;
    }
    while (nblocks--) {
        unsigned long long x[3];
        poly_load(x, m, hb);
        x[0] += h[0]; x[1] += h[1]; x[2] += h[2];
        poly_mul(h, x, st);
        m += 16;
    }
    st[POLY_H] = h[0]; st[POLY_H + 1] = h[1]; st[POLY_H + 2] = h[2];
}

void pelagic_poly1305_finish(unsigned long long *st, unsigned char *mac) {
    unsigned long long h0 = st[POLY_H], h1 = st[POLY_H + 1], h2 = st[POLY_H + 2], c;
    c = h1 >> 44; h1 &= M44;
    h2 += c; c = h2 >> 42; h2 &= M42;
    h0 += c * 5; c = h0 >> 44; h0 &= M44;
    h1 += c; c = h1 >> 44; h1 &= M44;
    h2 += c; c = h2 >> 42; h2 &= M42;
    h0 += c * 5; c = h0 >> 44; h0 &= M44;
    h1 += c;
    unsigned long long g0 = h0 + 5; c = g0 >> 44; g0 &= M44;
    unsigned long long g1 = h1 + c; c = g1 >> 44; g1 &= M44;
    unsigned long long g2 = h2 + c - (1ULL << 42);
    unsigned long long mask = (g2 >> 63) - 1;
    g0 &= mask; g1 &= mask; g2 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    unsigned long long t0 = st[POLY_PAD], t1 = st[POLY_PAD + 1];
    h0 += t0 & M44; c = h0 >> 44; h0 &= M44;
    h1 += (((t0 >> 44) | (t1 << 20)) & M44) + c; c = h1 >> 44; h1 &= M44;
    h2 += ((t1 >> 24) & M42) + c; h2 &= M42;
    unsigned long long lo = h0 | (h1 << 44);
    unsigned long long hi = (h1 >> 20) | (h2 << 24);
    memcpy(mac, &lo, 8);
    memcpy(mac + 8, &hi, 8);
}

/* X25519 with five 51-bit limbs and 128-bit products. The ladder performs the same operations in the same
   order as the Nim version and swaps with masks, never branches on key bits.
   Subtraction adds 4p so limbs stay non-negative; add and sub are lazy and
   every product input stays below 2^54. */
typedef unsigned long long u64;
typedef u64 fe[5];
#define M51 0x7ffffffffffffULL

static inline void fe_add(fe o, const fe a, const fe b) {
    for (int i = 0; i < 5; i++) o[i] = a[i] + b[i];
}
static inline void fe_sub(fe o, const fe a, const fe b) {
    o[0] = a[0] + 0x1fffffffffffb4ULL - b[0];
    for (int i = 1; i < 5; i++) o[i] = a[i] + 0x1ffffffffffffcULL - b[i];
}
static inline void fe_carry(fe a) {
    u64 c = a[0] >> 51; a[0] &= M51; a[1] += c;
    c = a[1] >> 51; a[1] &= M51; a[2] += c;
    c = a[2] >> 51; a[2] &= M51; a[3] += c;
    c = a[3] >> 51; a[3] &= M51; a[4] += c;
    c = a[4] >> 51; a[4] &= M51; a[0] += c * 19;
    c = a[0] >> 51; a[0] &= M51; a[1] += c;
}
static inline void fe_mul(fe o, const fe a, const fe b) {
    u64 a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4];
    u64 b0 = b[0], b1 = b[1], b2 = b[2], b3 = b[3], b4 = b[4];
    u64 b1_19 = b1 * 19, b2_19 = b2 * 19, b3_19 = b3 * 19, b4_19 = b4 * 19;
    u128 t0 = (u128)a0 * b0 + (u128)a1 * b4_19 + (u128)a2 * b3_19 + (u128)a3 * b2_19 + (u128)a4 * b1_19;
    u128 t1 = (u128)a0 * b1 + (u128)a1 * b0 + (u128)a2 * b4_19 + (u128)a3 * b3_19 + (u128)a4 * b2_19;
    u128 t2 = (u128)a0 * b2 + (u128)a1 * b1 + (u128)a2 * b0 + (u128)a3 * b4_19 + (u128)a4 * b3_19;
    u128 t3 = (u128)a0 * b3 + (u128)a1 * b2 + (u128)a2 * b1 + (u128)a3 * b0 + (u128)a4 * b4_19;
    u128 t4 = (u128)a0 * b4 + (u128)a1 * b3 + (u128)a2 * b2 + (u128)a3 * b1 + (u128)a4 * b0;
    u64 c, r0, r1, r2, r3, r4;
    r0 = (u64)t0 & M51; c = (u64)(t0 >> 51);
    t1 += c; r1 = (u64)t1 & M51; c = (u64)(t1 >> 51);
    t2 += c; r2 = (u64)t2 & M51; c = (u64)(t2 >> 51);
    t3 += c; r3 = (u64)t3 & M51; c = (u64)(t3 >> 51);
    t4 += c; r4 = (u64)t4 & M51; c = (u64)(t4 >> 51);
    r0 += c * 19; c = r0 >> 51; r0 &= M51; r1 += c;
    o[0] = r0; o[1] = r1; o[2] = r2; o[3] = r3; o[4] = r4;
}
static inline void fe_sq(fe o, const fe a) { fe_mul(o, a, a); }
static inline void fe_sqn(fe o, const fe a, int n) {
    fe_sq(o, a);
    while (--n > 0) fe_sq(o, o);
}
static inline void fe_mul_small(fe o, const fe a, u64 k) {
    u128 t0 = (u128)a[0] * k, t1 = (u128)a[1] * k, t2 = (u128)a[2] * k, t3 = (u128)a[3] * k, t4 = (u128)a[4] * k;
    u64 c;
    o[0] = (u64)t0 & M51; c = (u64)(t0 >> 51);
    t1 += c; o[1] = (u64)t1 & M51; c = (u64)(t1 >> 51);
    t2 += c; o[2] = (u64)t2 & M51; c = (u64)(t2 >> 51);
    t3 += c; o[3] = (u64)t3 & M51; c = (u64)(t3 >> 51);
    t4 += c; o[4] = (u64)t4 & M51; c = (u64)(t4 >> 51);
    o[0] += c * 19;
}
static inline void fe_cswap(fe a, fe b, u64 bit) {
    u64 m = 0 - bit;
    for (int i = 0; i < 5; i++) { u64 x = m & (a[i] ^ b[i]); a[i] ^= x; b[i] ^= x; }
}
static void fe_invert(fe o, const fe z) {
    fe t0, t1, t2, t3;
    fe_sq(t0, z);
    fe_sqn(t1, t0, 2); fe_mul(t1, z, t1);
    fe_mul(t0, t0, t1);
    fe_sq(t2, t0); fe_mul(t1, t1, t2);
    fe_sqn(t2, t1, 5); fe_mul(t1, t2, t1);
    fe_sqn(t2, t1, 10); fe_mul(t2, t2, t1);
    fe_sqn(t3, t2, 20); fe_mul(t2, t3, t2);
    fe_sqn(t2, t2, 10); fe_mul(t1, t2, t1);
    fe_sqn(t2, t1, 50); fe_mul(t2, t2, t1);
    fe_sqn(t3, t2, 100); fe_mul(t2, t3, t2);
    fe_sqn(t2, t2, 50); fe_mul(t1, t2, t1);
    fe_sqn(t1, t1, 5); fe_mul(o, t1, t0);
}
static void fe_unpack(fe o, const unsigned char *s) {
    u64 w0 = le64(s), w1 = le64(s + 8), w2 = le64(s + 16), w3 = le64(s + 24) & 0x7fffffffffffffffULL;
    o[0] = w0 & M51;
    o[1] = ((w0 >> 51) | (w1 << 13)) & M51;
    o[2] = ((w1 >> 38) | (w2 << 26)) & M51;
    o[3] = ((w2 >> 25) | (w3 << 39)) & M51;
    o[4] = w3 >> 12;
}
static void fe_pack(unsigned char *s, fe a) {
    fe_carry(a); fe_carry(a);
    u64 q = (a[0] + 19) >> 51;
    q = (a[1] + q) >> 51; q = (a[2] + q) >> 51; q = (a[3] + q) >> 51; q = (a[4] + q) >> 51;
    a[0] += 19 * q;
    u64 c = a[0] >> 51; a[0] &= M51; a[1] += c;
    c = a[1] >> 51; a[1] &= M51; a[2] += c;
    c = a[2] >> 51; a[2] &= M51; a[3] += c;
    c = a[3] >> 51; a[3] &= M51; a[4] += c;
    a[4] &= M51;
    u64 w0 = a[0] | (a[1] << 51), w1 = (a[1] >> 13) | (a[2] << 38);
    u64 w2 = (a[2] >> 26) | (a[3] << 25), w3 = (a[3] >> 39) | (a[4] << 12);
    memcpy(s, &w0, 8); memcpy(s + 8, &w1, 8); memcpy(s + 16, &w2, 8); memcpy(s + 24, &w3, 8);
}

void pelagic_x25519(unsigned char *out, const unsigned char *scalar, const unsigned char *point) {
    unsigned char z[32];
    memcpy(z, scalar, 32);
    z[31] = (z[31] & 127) | 64;
    z[0] &= 248;
    fe x, a = {1, 0, 0, 0, 0}, b, c = {0, 0, 0, 0, 0}, d = {1, 0, 0, 0, 0}, e, f, e2;
    fe_unpack(x, point);
    memcpy(b, x, sizeof b);
    u64 swap = 0;
    for (int i = 254; i >= 0; i--) {
        u64 r = (z[i >> 3] >> (i & 7)) & 1;
        swap ^= r;
        fe_cswap(a, b, swap);
        fe_cswap(c, d, swap);
        swap = r;
        fe_add(e, a, c); fe_carry(e);
        fe_sub(a, a, c); fe_carry(a);
        fe_add(c, b, d); fe_carry(c);
        fe_sub(b, b, d); fe_carry(b);
        fe_sq(d, e);
        fe_sq(f, a);
        fe_mul(a, c, a);
        fe_mul(c, b, e);
        fe_add(e2, a, c); fe_carry(e2);
        fe_sub(a, a, c); fe_carry(a);
        fe_sq(b, a);
        fe_sub(c, d, f); fe_carry(c);
        fe_mul_small(a, c, 121665);
        fe_add(a, a, d); fe_carry(a);
        fe_mul(c, c, a);
        fe_mul(a, d, f);
        fe_mul(d, b, x);
        fe_sq(b, e2);
    }
    fe_cswap(a, b, swap);
    fe_cswap(c, d, swap);
    fe_invert(c, c);
    fe_mul(a, a, c);
    fe_pack(out, a);
    __asm__ volatile("" ::: "memory");
    memset(z, 0, sizeof z);
}

/* Ed25519 group operations on the same 51-bit field. Points are in extended
   coordinates with the unified addition formula of the Nim version. Signing
   uses the fixed-window base table with mask-based selection; the double
   scalar multiplication used by verification handles only public data. */
typedef struct { fe X, Y, Z, T; } ge;
typedef struct { fe ypx, ymx, z, t2d; } gec;

static fe ed_d, ed_d2, ed_sqrtm1;
static gec ed_base[32][8];
static int ed_ready;

static inline void fe_addc(fe o, const fe a, const fe b) { fe_add(o, a, b); fe_carry(o); }
static inline void fe_subc(fe o, const fe a, const fe b) { fe_sub(o, a, b); fe_carry(o); }
static inline void fe_set(fe o, u64 v) { o[0] = v; o[1] = o[2] = o[3] = o[4] = 0; }
static inline void fe_cmov(fe a, const fe b, u64 bit) {
    u64 m = 0 - bit;
    for (int i = 0; i < 5; i++) a[i] ^= m & (a[i] ^ b[i]);
}

static void fe_pow2523(fe o, const fe z) {
    fe t0, t1, t2;
    fe_sq(t0, z);
    fe_sqn(t1, t0, 2); fe_mul(t1, z, t1);
    fe_mul(t0, t0, t1);
    fe_sq(t0, t0); fe_mul(t0, t1, t0);
    fe_sqn(t1, t0, 5); fe_mul(t0, t1, t0);
    fe_sqn(t1, t0, 10); fe_mul(t1, t1, t0);
    fe_sqn(t2, t1, 20); fe_mul(t1, t2, t1);
    fe_sqn(t1, t1, 10); fe_mul(t0, t1, t0);
    fe_sqn(t1, t0, 50); fe_mul(t1, t1, t0);
    fe_sqn(t2, t1, 100); fe_mul(t1, t2, t1);
    fe_sqn(t1, t1, 50); fe_mul(t0, t1, t0);
    fe_sqn(t0, t0, 2); fe_mul(o, t0, z);
}

static inline int fe_parity(const fe a) {
    fe t;
    memcpy(t, a, sizeof t);
    unsigned char b[32];
    fe_pack(b, t);
    return b[0] & 1;
}
static inline int fe_equal(const fe a, const fe b) {
    fe s, t;
    memcpy(s, a, sizeof s);
    memcpy(t, b, sizeof t);
    unsigned char x[32], y[32];
    fe_pack(x, s);
    fe_pack(y, t);
    return memcmp(x, y, 32) == 0;
}

static void ge_identity(ge *p) { fe_set(p->X, 0); fe_set(p->Y, 1); fe_set(p->Z, 1); fe_set(p->T, 0); }

static void ge_to_cached(gec *c, const ge *p) {
    fe_addc(c->ypx, p->Y, p->X);
    fe_subc(c->ymx, p->Y, p->X);
    memcpy(c->z, p->Z, sizeof(fe));
    fe_mul(c->t2d, p->T, ed_d2);
}

static void ge_add(ge *r, const ge *p, const gec *q) {
    fe a, b, c, d, e, f, g, h, t;
    fe_subc(t, p->Y, p->X); fe_mul(a, t, q->ymx);
    fe_addc(t, p->Y, p->X); fe_mul(b, t, q->ypx);
    fe_mul(c, p->T, q->t2d);
    fe_mul(d, p->Z, q->z); fe_addc(d, d, d);
    fe_subc(e, b, a); fe_subc(f, d, c); fe_addc(g, d, c); fe_addc(h, b, a);
    fe_mul(r->X, e, f); fe_mul(r->Y, h, g); fe_mul(r->Z, g, f); fe_mul(r->T, e, h);
}

static void ge_double(ge *r, const ge *p) {
    fe a, b, c, e, f, g, h, t, zero;
    fe_set(zero, 0);
    fe_sq(a, p->X); fe_sq(b, p->Y); fe_sq(c, p->Z); fe_addc(c, c, c);
    fe_addc(t, p->X, p->Y); fe_sq(e, t); fe_subc(e, e, a); fe_subc(e, e, b);
    fe_subc(g, b, a);
    fe_subc(f, g, c);
    fe_addc(t, a, b); fe_subc(h, zero, t);
    fe_mul(r->X, e, f); fe_mul(r->Y, g, h); fe_mul(r->Z, f, g); fe_mul(r->T, e, h);
}

static void ge_cneg(gec *c, u64 bit) {
    fe t, zero;
    fe_set(zero, 0);
    memcpy(t, c->ypx, sizeof t);
    fe_cmov(c->ypx, c->ymx, bit);
    fe_cmov(c->ymx, t, bit);
    fe_subc(t, zero, c->t2d);
    fe_cmov(c->t2d, t, bit);
}

static void ge_encode(unsigned char *out, const ge *p) {
    fe zi, x, y;
    fe_invert(zi, p->Z);
    fe_mul(x, p->X, zi);
    fe_mul(y, p->Y, zi);
    fe_pack(out, y);
    out[31] ^= (unsigned char)(fe_parity(x) << 7);
}

/* Returns 1 and the point (negated if requested) when b encodes a point on
   the curve with a canonical y; 0 otherwise. Variable time: public data. */
static int ge_decode(ge *r, const unsigned char *b, int negate) {
    int low = 1;
    for (int i = 1; i < 31; i++) if (b[i] != 0xff) low = 0;
    if (low && (b[31] & 0x7f) == 0x7f && b[0] >= 0xed) return 0;
    fe y, y2, u, v, v3, v7, t, x, one, chk;
    fe_unpack(y, b);
    fe_set(one, 1);
    fe_sq(y2, y);
    fe_subc(u, y2, one);
    fe_mul(v, y2, ed_d); fe_addc(v, v, one);
    fe_sq(v3, v); fe_mul(v3, v3, v);
    fe_sq(v7, v3); fe_mul(v7, v7, v);
    fe_mul(t, u, v7);
    fe_pow2523(t, t);
    fe_mul(x, t, v3); fe_mul(x, x, u);
    fe_sq(chk, x); fe_mul(chk, chk, v);
    if (!fe_equal(chk, u)) {
        fe_mul(x, x, ed_sqrtm1);
        fe_sq(chk, x); fe_mul(chk, chk, v);
        if (!fe_equal(chk, u)) return 0;
    }
    int sign = b[31] >> 7;
    fe zero; fe_set(zero, 0);
    if (fe_equal(x, zero) && sign) return 0;
    if ((fe_parity(x) != sign) != (negate != 0)) { fe_subc(t, zero, x); memcpy(x, t, sizeof x); }
    memcpy(r->X, x, sizeof x);
    memcpy(r->Y, y, sizeof y);
    fe_set(r->Z, 1);
    fe_mul(r->T, x, y);
    return 1;
}

void pelagic_ed_init(void) {
    if (ed_ready) return;
    fe n, m, mi, t, zero;
    fe_set(zero, 0);
    fe_set(n, 121665); fe_set(m, 121666);
    fe_invert(mi, m);
    fe_mul(t, n, mi);
    fe_subc(ed_d, zero, t);
    fe_addc(ed_d2, ed_d, ed_d);
    static const unsigned char si[32] = {0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18, 0x43, 0x2f,
                                         0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b};
    fe_unpack(ed_sqrtm1, si);
    unsigned char benc[32];
    memset(benc, 0x66, 32);
    benc[0] = 0x58;
    ge base;
    ge_decode(&base, benc, 0);
    for (int k = 0; k < 32; k++) {
        gec cb;
        ge_to_cached(&cb, &base);
        ge p = base;
        ge_to_cached(&ed_base[k][0], &p);
        for (int j = 1; j < 8; j++) {
            ge_add(&p, &p, &cb);
            ge_to_cached(&ed_base[k][j], &p);
        }
        for (int i = 0; i < 8; i++) ge_double(&base, &base);
    }
    ed_ready = 1;
}

static void select_base(gec *out, int k, int digit) {
    u64 neg = (u64)((long long)digit >> 63) & 1;
    int abs = digit - (int)(2 * neg * (u64)digit);
    fe_set(out->ypx, 1); fe_set(out->ymx, 1); fe_set(out->z, 1); fe_set(out->t2d, 0);
    for (int j = 1; j <= 8; j++) {
        u64 eq = (u64)(((unsigned)(abs ^ j) - 1) >> 31) & 1;
        fe_cmov(out->ypx, ed_base[k][j - 1].ypx, eq);
        fe_cmov(out->ymx, ed_base[k][j - 1].ymx, eq);
        fe_cmov(out->z, ed_base[k][j - 1].z, eq);
        fe_cmov(out->t2d, ed_base[k][j - 1].t2d, eq);
    }
    ge_cneg(out, neg);
}

static void ge_base_mult(ge *r, const unsigned char *a) {
    signed char e[64];
    for (int i = 0; i < 32; i++) { e[2 * i] = a[i] & 15; e[2 * i + 1] = a[i] >> 4; }
    int carry = 0;
    for (int i = 0; i < 63; i++) {
        e[i] += carry;
        carry = (e[i] + 8) >> 4;
        e[i] -= carry << 4;
    }
    e[63] += carry;
    gec c;
    ge_identity(r);
    for (int i = 1; i < 64; i += 2) { select_base(&c, i / 2, e[i]); ge_add(r, r, &c); }
    for (int i = 0; i < 4; i++) ge_double(r, r);
    for (int i = 0; i < 64; i += 2) { select_base(&c, i / 2, e[i]); ge_add(r, r, &c); }
    memset(e, 0, sizeof e);
}

void pelagic_ed_base_mult(unsigned char *out, const unsigned char *a) {
    ge r;
    ge_base_mult(&r, a);
    ge_encode(out, &r);
}

/* out = encode(k * (-A) + s * B); returns 0 if the public key does not decode. */
int pelagic_ed_verify_point(unsigned char *out, const unsigned char *pub, const unsigned char *k, const unsigned char *s) {
    ge negA, r, sb;
    if (!ge_decode(&negA, pub, 1)) return 0;
    gec tab[8];
    ge p = negA;
    ge_to_cached(&tab[0], &p);
    for (int j = 1; j < 8; j++) { ge_add(&p, &p, &tab[0]); ge_to_cached(&tab[j], &p); }
    signed char e[64];
    for (int i = 0; i < 32; i++) { e[2 * i] = k[i] & 15; e[2 * i + 1] = k[i] >> 4; }
    int carry = 0;
    for (int i = 0; i < 63; i++) { e[i] += carry; carry = (e[i] + 8) >> 4; e[i] -= carry << 4; }
    e[63] += carry;
    ge_identity(&r);
    for (int i = 63; i >= 0; i--) {
        if (i != 63) for (int d = 0; d < 4; d++) ge_double(&r, &r);
        if (e[i] != 0) {
            gec c = tab[(e[i] < 0 ? -e[i] : e[i]) - 1];
            ge_cneg(&c, e[i] < 0);
            ge_add(&r, &r, &c);
        }
    }
    ge_base_mult(&sb, s);
    gec cs;
    ge_to_cached(&cs, &sb);
    ge_add(&r, &r, &cs);
    ge_encode(out, &r);
    return 1;
}

/* Four Keccak-f[1600] permutations at once, one state per 64-bit lane of a
   256-bit vector, for ML-KEM matrix expansion and noise generation. */
#include <immintrin.h>
#include <stdint.h>

static const unsigned long long keccak_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
static const unsigned char keccak_rot[25] = {0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43,
                                             25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14};

#define ROL64(x, n) _mm256_or_si256(_mm256_slli_epi64((x), (n)), _mm256_srli_epi64((x), 64 - (n)))

__attribute__((target("avx2")))
static void keccak4_permute(__m256i *s) {
    for (int round = 0; round < 24; round++) {
        __m256i c[5], d[5], b[25];
#pragma GCC unroll 5
        for (int x = 0; x < 5; x++)
            c[x] = _mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(s[x], s[x + 5]), _mm256_xor_si256(s[x + 10], s[x + 15])), s[x + 20]);
#pragma GCC unroll 5
        for (int x = 0; x < 5; x++) d[x] = _mm256_xor_si256(c[(x + 4) % 5], ROL64(c[(x + 1) % 5], 1));
#pragma GCC unroll 5
        for (int y = 0; y < 5; y++)
#pragma GCC unroll 5
            for (int x = 0; x < 5; x++) {
                int i = x + 5 * y;
                __m256i t = _mm256_xor_si256(s[i], d[x]);
                int n = keccak_rot[i];
                b[y + 5 * ((2 * x + 3 * y) % 5)] = n ? ROL64(t, n) : t;
            }
#pragma GCC unroll 5
        for (int y = 0; y < 5; y++)
#pragma GCC unroll 5
            for (int x = 0; x < 5; x++)
                s[x + 5 * y] = _mm256_xor_si256(b[x + 5 * y], _mm256_andnot_si256(b[(x + 1) % 5 + 5 * y], b[(x + 2) % 5 + 5 * y]));
        s[0] = _mm256_xor_si256(s[0], _mm256_set1_epi64x((long long)keccak_rc[round]));
    }
}

/* Absorb one padded block per state (message shorter than the rate, SHAKE
   padding 0x1f ... 0x80) and leave the states ready to squeeze. */
__attribute__((target("avx2")))
static void shake4_absorb_once(__m256i *s, int rate, const unsigned char *const *in, size_t inlen) {
    unsigned char blk[4][200];
    for (int l = 0; l < 4; l++) {
        memset(blk[l], 0, 200);
        memcpy(blk[l], in[l], inlen);
        blk[l][inlen] ^= 0x1f;
        blk[l][rate - 1] ^= 0x80;
    }
    for (int i = 0; i < 25; i++) {
        if (i < rate / 8) {
            unsigned long long w[4];
            for (int l = 0; l < 4; l++) memcpy(&w[l], blk[l] + 8 * i, 8);
            s[i] = _mm256_set_epi64x((long long)w[3], (long long)w[2], (long long)w[1], (long long)w[0]);
        } else {
            s[i] = _mm256_setzero_si256();
        }
    }
}

/* Squeeze one rate-sized block from each state (permutes first). */
__attribute__((target("avx2")))
static void shake4_squeeze_block(__m256i *s, int rate, unsigned char *const *out) {
    keccak4_permute(s);
    for (int i = 0; i < rate / 8; i++) {
        unsigned long long w[4];
        _mm256_storeu_si256((__m256i *)w, s[i]);
        for (int l = 0; l < 4; l++) memcpy(out[l] + 8 * i, &w[l], 8);
    }
}

/* Four SampleNTT calls: SHAKE128(rho || b0 || b1) for each pair in ij. */
__attribute__((target("avx2")))
void pelagic_mlkem_sample_ntt4(short *out, const unsigned char *rho, const unsigned char *ij) {
    unsigned char seed[4][34];
    const unsigned char *in[4];
    for (int l = 0; l < 4; l++) {
        memcpy(seed[l], rho, 32);
        seed[l][32] = ij[2 * l];
        seed[l][33] = ij[2 * l + 1];
        in[l] = seed[l];
    }
    __m256i s[25];
    shake4_absorb_once(s, 168, in, 34);
    int n[4] = {0, 0, 0, 0};
    unsigned char buf[4][168];
    unsigned char *bp[4] = {buf[0], buf[1], buf[2], buf[3]};
    while (n[0] < 256 || n[1] < 256 || n[2] < 256 || n[3] < 256) {
        shake4_squeeze_block(s, 168, bp);
        for (int l = 0; l < 4; l++) {
            for (int pos = 0; pos < 168 && n[l] < 256; pos += 3) {
                int d1 = buf[l][pos] | ((buf[l][pos + 1] & 0x0f) << 8);
                int d2 = (buf[l][pos + 1] >> 4) | (buf[l][pos + 2] << 4);
                if (d1 < 3329) out[256 * l + n[l]++] = (short)d1;
                if (d2 < 3329 && n[l] < 256) out[256 * l + n[l]++] = (short)d2;
            }
        }
    }
}

/* Four PRF outputs: SHAKE256(seed32 || nonce) for each nonce, outlen bytes
   (at most 272) each, written at out + 272 * lane. */
__attribute__((target("avx2")))
void pelagic_mlkem_prf4(unsigned char *out, const unsigned char *seed, const unsigned char *nonces, size_t outlen) {
    unsigned char in_[4][33];
    const unsigned char *in[4];
    for (int l = 0; l < 4; l++) {
        memcpy(in_[l], seed, 32);
        in_[l][32] = nonces[l];
        in[l] = in_[l];
    }
    __m256i s[25];
    shake4_absorb_once(s, 136, in, 33);
    unsigned char blk[4][136];
    unsigned char *bp[4] = {blk[0], blk[1], blk[2], blk[3]};
    for (size_t done = 0; done < outlen; done += 136) {
        shake4_squeeze_block(s, 136, bp);
        size_t n = outlen - done < 136 ? outlen - done : 136;
        for (int l = 0; l < 4; l++) memcpy(out + 272 * l + done, blk[l], n);
    }
}

/* ML-KEM number-theoretic transform on 16 coefficients per vector. The
   arithmetic is the scalar code's, step for step (Montgomery with
   q^-1 = 62209, Barrett with 20159), so results are identical integers, not
   merely equal mod q. Layers of length 128 to 16 combine whole vectors;
   lengths 8, 4 and 2 pair two vectors and shuffle them so that each butterfly
   operand sits in the same lane of two vectors. */
static short mk_zetas[128];
static short mk_t[2][3][8][16], mk_tq[2][3][8][16];
static short mk_basez[256], mk_baseq[256];

void pelagic_mlkem_init(const short *zetas) {
    for (int i = 0; i < 128; i++) mk_zetas[i] = zetas[i];
    for (int inv = 0; inv < 2; inv++) {
        for (int li = 0; li < 3; li++) {
            int len = 8 >> li;
            int groups = 128 / len;
            for (int m = 0; m < 8; m++) {
                short zv[16];
                #define ZF(g) (inv ? zetas[2 * groups - 1 - (g)] : zetas[groups + (g)])
                if (len == 8) {
                    for (int l = 0; l < 8; l++) { zv[l] = ZF(2 * m); zv[8 + l] = ZF(2 * m + 1); }
                } else if (len == 4) {
                    for (int l = 0; l < 4; l++) {
                        zv[l] = ZF(4 * m); zv[4 + l] = ZF(4 * m + 2);
                        zv[8 + l] = ZF(4 * m + 1); zv[12 + l] = ZF(4 * m + 3);
                    }
                } else {
                    for (int l = 0; l < 2; l++) {
                        zv[l] = ZF(8 * m); zv[2 + l] = ZF(8 * m + 1);
                        zv[4 + l] = ZF(8 * m + 4); zv[6 + l] = ZF(8 * m + 5);
                        zv[8 + l] = ZF(8 * m + 2); zv[10 + l] = ZF(8 * m + 3);
                        zv[12 + l] = ZF(8 * m + 6); zv[14 + l] = ZF(8 * m + 7);
                    }
                }
                #undef ZF
                for (int l = 0; l < 16; l++) {
                    mk_t[inv][li][m][l] = zv[l];
                    mk_tq[inv][li][m][l] = (short)((unsigned)((unsigned short)zv[l]) * 62209u);
                }
            }
        }
    }
    for (int c = 0; c < 256; c++) {
        short z = zetas[64 + c / 4];
        short v = (c % 4 < 2) ? z : (short)-z;
        mk_basez[c] = v;
        mk_baseq[c] = (short)((unsigned)((unsigned short)v) * 62209u);
    }
}

#define V16 __m256i
#define LD(p) _mm256_loadu_si256((const __m256i *)(p))
#define ST(p, x) _mm256_storeu_si256((__m256i *)(p), (x))

__attribute__((target("avx2"))) static inline V16 mont_z(V16 b, V16 z, V16 zq, V16 vq) {
    V16 lo = _mm256_mullo_epi16(b, zq);
    V16 hi = _mm256_mulhi_epi16(b, z);
    return _mm256_sub_epi16(hi, _mm256_mulhi_epi16(lo, vq));
}
__attribute__((target("avx2"))) static inline V16 mont_vv(V16 a, V16 b, V16 vq, V16 vqinv) {
    V16 lo = _mm256_mullo_epi16(a, b);
    V16 hi = _mm256_mulhi_epi16(a, b);
    return _mm256_sub_epi16(hi, _mm256_mulhi_epi16(_mm256_mullo_epi16(lo, vqinv), vq));
}
__attribute__((target("avx2"))) static inline V16 barrett16(V16 a, V16 vq) {
    V16 t = _mm256_mulhi_epi16(a, _mm256_set1_epi16(20159));
    t = _mm256_srai_epi16(_mm256_add_epi16(t, _mm256_set1_epi16(512)), 10);
    return _mm256_sub_epi16(a, _mm256_mullo_epi16(t, vq));
}

__attribute__((target("avx2")))
void pelagic_mlkem_ntt(short *r) {
    V16 v[16];
    const V16 vq = _mm256_set1_epi16(3329);
    for (int i = 0; i < 16; i++) v[i] = LD(r + 16 * i);
    int k = 1;
    for (int span = 8; span >= 1; span >>= 1) {
        for (int base = 0; base < 16; base += 2 * span) {
            short z = mk_zetas[k++];
            V16 zv = _mm256_set1_epi16(z), zq = _mm256_set1_epi16((short)((unsigned)((unsigned short)z) * 62209u));
            for (int j = base; j < base + span; j++) {
                V16 t = mont_z(v[j + span], zv, zq, vq);
                v[j + span] = _mm256_sub_epi16(v[j], t);
                v[j] = _mm256_add_epi16(v[j], t);
            }
        }
    }
    for (int m = 0; m < 8; m++) {
        V16 a = v[2 * m], b = v[2 * m + 1];
        V16 lo = _mm256_permute2x128_si256(a, b, 0x20), hi = _mm256_permute2x128_si256(a, b, 0x31);
        V16 t = mont_z(hi, LD(mk_t[0][0][m]), LD(mk_tq[0][0][m]), vq);
        hi = _mm256_sub_epi16(lo, t); lo = _mm256_add_epi16(lo, t);
        v[2 * m] = _mm256_permute2x128_si256(lo, hi, 0x20);
        v[2 * m + 1] = _mm256_permute2x128_si256(lo, hi, 0x31);
    }
    for (int m = 0; m < 8; m++) {
        V16 a = v[2 * m], b = v[2 * m + 1];
        V16 lo = _mm256_unpacklo_epi64(a, b), hi = _mm256_unpackhi_epi64(a, b);
        V16 t = mont_z(hi, LD(mk_t[0][1][m]), LD(mk_tq[0][1][m]), vq);
        hi = _mm256_sub_epi16(lo, t); lo = _mm256_add_epi16(lo, t);
        v[2 * m] = _mm256_unpacklo_epi64(lo, hi);
        v[2 * m + 1] = _mm256_unpackhi_epi64(lo, hi);
    }
    for (int m = 0; m < 8; m++) {
        V16 a = _mm256_shuffle_epi32(v[2 * m], 0xD8), b = _mm256_shuffle_epi32(v[2 * m + 1], 0xD8);
        V16 lo = _mm256_unpacklo_epi64(a, b), hi = _mm256_unpackhi_epi64(a, b);
        V16 t = mont_z(hi, LD(mk_t[0][2][m]), LD(mk_tq[0][2][m]), vq);
        hi = _mm256_sub_epi16(lo, t); lo = _mm256_add_epi16(lo, t);
        v[2 * m] = _mm256_shuffle_epi32(_mm256_unpacklo_epi64(lo, hi), 0xD8);
        v[2 * m + 1] = _mm256_shuffle_epi32(_mm256_unpackhi_epi64(lo, hi), 0xD8);
    }
    for (int i = 0; i < 16; i++) ST(r + 16 * i, v[i]);
}

__attribute__((target("avx2")))
void pelagic_mlkem_invntt(short *r) {
    V16 v[16];
    const V16 vq = _mm256_set1_epi16(3329);
    for (int i = 0; i < 16; i++) v[i] = LD(r + 16 * i);
    for (int m = 0; m < 8; m++) {
        V16 a = _mm256_shuffle_epi32(v[2 * m], 0xD8), b = _mm256_shuffle_epi32(v[2 * m + 1], 0xD8);
        V16 lo = _mm256_unpacklo_epi64(a, b), hi = _mm256_unpackhi_epi64(a, b);
        V16 s = barrett16(_mm256_add_epi16(lo, hi), vq);
        V16 d = mont_z(_mm256_sub_epi16(hi, lo), LD(mk_t[1][2][m]), LD(mk_tq[1][2][m]), vq);
        v[2 * m] = _mm256_shuffle_epi32(_mm256_unpacklo_epi64(s, d), 0xD8);
        v[2 * m + 1] = _mm256_shuffle_epi32(_mm256_unpackhi_epi64(s, d), 0xD8);
    }
    for (int m = 0; m < 8; m++) {
        V16 a = v[2 * m], b = v[2 * m + 1];
        V16 lo = _mm256_unpacklo_epi64(a, b), hi = _mm256_unpackhi_epi64(a, b);
        V16 s = barrett16(_mm256_add_epi16(lo, hi), vq);
        V16 d = mont_z(_mm256_sub_epi16(hi, lo), LD(mk_t[1][1][m]), LD(mk_tq[1][1][m]), vq);
        v[2 * m] = _mm256_unpacklo_epi64(s, d);
        v[2 * m + 1] = _mm256_unpackhi_epi64(s, d);
    }
    for (int m = 0; m < 8; m++) {
        V16 a = v[2 * m], b = v[2 * m + 1];
        V16 lo = _mm256_permute2x128_si256(a, b, 0x20), hi = _mm256_permute2x128_si256(a, b, 0x31);
        V16 s = barrett16(_mm256_add_epi16(lo, hi), vq);
        V16 d = mont_z(_mm256_sub_epi16(hi, lo), LD(mk_t[1][0][m]), LD(mk_tq[1][0][m]), vq);
        v[2 * m] = _mm256_permute2x128_si256(s, d, 0x20);
        v[2 * m + 1] = _mm256_permute2x128_si256(s, d, 0x31);
    }
    int k = 15;
    for (int span = 1; span <= 8; span <<= 1) {
        for (int base = 0; base < 16; base += 2 * span) {
            short z = mk_zetas[k--];
            V16 zv = _mm256_set1_epi16(z), zq = _mm256_set1_epi16((short)((unsigned)((unsigned short)z) * 62209u));
            for (int j = base; j < base + span; j++) {
                V16 t = v[j];
                v[j] = barrett16(_mm256_add_epi16(t, v[j + span]), vq);
                v[j + span] = mont_z(_mm256_sub_epi16(v[j + span], t), zv, zq, vq);
            }
        }
    }
    V16 f = _mm256_set1_epi16(1441), fq = _mm256_set1_epi16((short)(1441u * 62209u));
    for (int i = 0; i < 16; i++) ST(r + 16 * i, mont_z(v[i], f, fq, vq));
}

__attribute__((target("avx2")))
void pelagic_mlkem_basemul_acc(short *r, const short *a, const short *b) {
    const V16 vq = _mm256_set1_epi16(3329), vqinv = _mm256_set1_epi16((short)62209);
    for (int i = 0; i < 16; i++) {
        V16 x = LD(a + 16 * i), y = LD(b + 16 * i);
        V16 ysw = _mm256_or_si256(_mm256_slli_epi32(y, 16), _mm256_srli_epi32(y, 16));
        V16 m1 = mont_vv(x, y, vq, vqinv);
        V16 m2 = mont_vv(x, ysw, vq, vqinv);
        V16 m1sw = _mm256_or_si256(_mm256_slli_epi32(m1, 16), _mm256_srli_epi32(m1, 16));
        V16 t = mont_z(m1sw, LD(mk_basez + 16 * i), LD(mk_baseq + 16 * i), vq);
        V16 even = _mm256_add_epi16(t, m1);
        V16 m2sw = _mm256_or_si256(_mm256_slli_epi32(m2, 16), _mm256_srli_epi32(m2, 16));
        V16 odd = _mm256_add_epi16(m2, m2sw);
        V16 res = _mm256_blend_epi16(even, odd, 0xAA);
        ST(r + 16 * i, _mm256_add_epi16(LD(r + 16 * i), res));
    }
}

/* ML-DSA number-theoretic transform on eight 32-bit coefficients per vector,
   the scalar code's arithmetic step for step (Montgomery with q^-1 mod 2^32).
   Lengths 128 to 8 combine whole vectors, lengths 4, 2 and 1 pair two vectors
   and shuffle. */
static int md_zetas[256];
static int md_t[2][3][16][8];
static int md_scale;

void pelagic_mldsa_init(const int *zetas, int scale) {
    for (int i = 0; i < 256; i++) md_zetas[i] = zetas[i];
    md_scale = scale;
    for (int inv = 0; inv < 2; inv++) {
        for (int li = 0; li < 3; li++) {
            int len = 4 >> li;
            int groups = 128 / len;
            for (int m = 0; m < 16; m++) {
                int zv[8];
                #define MZ(g) (inv ? -zetas[2 * groups - 1 - (g)] : zetas[groups + (g)])
                if (len == 4) {
                    for (int l = 0; l < 4; l++) { zv[l] = MZ(2 * m); zv[4 + l] = MZ(2 * m + 1); }
                } else if (len == 2) {
                    for (int l = 0; l < 2; l++) {
                        zv[l] = MZ(4 * m); zv[2 + l] = MZ(4 * m + 2);
                        zv[4 + l] = MZ(4 * m + 1); zv[6 + l] = MZ(4 * m + 3);
                    }
                } else {
                    zv[0] = MZ(8 * m); zv[1] = MZ(8 * m + 1); zv[2] = MZ(8 * m + 4); zv[3] = MZ(8 * m + 5);
                    zv[4] = MZ(8 * m + 2); zv[5] = MZ(8 * m + 3); zv[6] = MZ(8 * m + 6); zv[7] = MZ(8 * m + 7);
                }
                #undef MZ
                for (int l = 0; l < 8; l++) md_t[inv][li][m][l] = zv[l];
            }
        }
    }
}

/* a * b * 2^-32 mod q for eight lanes, exactly the scalar montReduce. */
__attribute__((target("avx2"))) static inline V16 mont32(V16 a, V16 b) {
    const V16 vq = _mm256_set1_epi32(8380417), vqinv = _mm256_set1_epi32(58728449);
    V16 pe = _mm256_mul_epi32(a, b);
    V16 po = _mm256_mul_epi32(_mm256_srli_epi64(a, 32), _mm256_srli_epi64(b, 32));
    V16 te = _mm256_mul_epi32(pe, vqinv), to = _mm256_mul_epi32(po, vqinv);
    V16 re = _mm256_sub_epi64(pe, _mm256_mul_epi32(te, vq));
    V16 ro = _mm256_sub_epi64(po, _mm256_mul_epi32(to, vq));
    return _mm256_blend_epi32(_mm256_srli_epi64(re, 32), ro, 0xAA);
}

__attribute__((target("avx2")))
void pelagic_mldsa_ntt(int *a) {
    V16 v[32];
    for (int i = 0; i < 32; i++) v[i] = LD(a + 8 * i);
    int k = 1;
    for (int span = 16; span >= 1; span >>= 1) {
        for (int base = 0; base < 32; base += 2 * span) {
            V16 z = _mm256_set1_epi32(md_zetas[k++]);
            for (int j = base; j < base + span; j++) {
                V16 t = mont32(v[j + span], z);
                v[j + span] = _mm256_sub_epi32(v[j], t);
                v[j] = _mm256_add_epi32(v[j], t);
            }
        }
    }
    for (int m = 0; m < 16; m++) {
        V16 x = v[2 * m], y = v[2 * m + 1];
        V16 lo = _mm256_permute2x128_si256(x, y, 0x20), hi = _mm256_permute2x128_si256(x, y, 0x31);
        V16 t = mont32(hi, LD(md_t[0][0][m]));
        hi = _mm256_sub_epi32(lo, t); lo = _mm256_add_epi32(lo, t);
        v[2 * m] = _mm256_permute2x128_si256(lo, hi, 0x20);
        v[2 * m + 1] = _mm256_permute2x128_si256(lo, hi, 0x31);
    }
    for (int m = 0; m < 16; m++) {
        V16 x = v[2 * m], y = v[2 * m + 1];
        V16 lo = _mm256_unpacklo_epi64(x, y), hi = _mm256_unpackhi_epi64(x, y);
        V16 t = mont32(hi, LD(md_t[0][1][m]));
        hi = _mm256_sub_epi32(lo, t); lo = _mm256_add_epi32(lo, t);
        v[2 * m] = _mm256_unpacklo_epi64(lo, hi);
        v[2 * m + 1] = _mm256_unpackhi_epi64(lo, hi);
    }
    for (int m = 0; m < 16; m++) {
        V16 x = v[2 * m], y = v[2 * m + 1];
        V16 lo = _mm256_castps_si256(_mm256_shuffle_ps(_mm256_castsi256_ps(x), _mm256_castsi256_ps(y), 0x88));
        V16 hi = _mm256_castps_si256(_mm256_shuffle_ps(_mm256_castsi256_ps(x), _mm256_castsi256_ps(y), 0xDD));
        V16 t = mont32(hi, LD(md_t[0][2][m]));
        hi = _mm256_sub_epi32(lo, t); lo = _mm256_add_epi32(lo, t);
        v[2 * m] = _mm256_unpacklo_epi32(lo, hi);
        v[2 * m + 1] = _mm256_unpackhi_epi32(lo, hi);
    }
    for (int i = 0; i < 32; i++) ST(a + 8 * i, v[i]);
}

__attribute__((target("avx2")))
void pelagic_mldsa_invntt(int *a) {
    V16 v[32];
    for (int i = 0; i < 32; i++) v[i] = LD(a + 8 * i);
    for (int m = 0; m < 16; m++) {
        V16 x = v[2 * m], y = v[2 * m + 1];
        V16 lo = _mm256_castps_si256(_mm256_shuffle_ps(_mm256_castsi256_ps(x), _mm256_castsi256_ps(y), 0x88));
        V16 hi = _mm256_castps_si256(_mm256_shuffle_ps(_mm256_castsi256_ps(x), _mm256_castsi256_ps(y), 0xDD));
        V16 s = _mm256_add_epi32(lo, hi);
        V16 d = mont32(_mm256_sub_epi32(lo, hi), LD(md_t[1][2][m]));
        v[2 * m] = _mm256_unpacklo_epi32(s, d);
        v[2 * m + 1] = _mm256_unpackhi_epi32(s, d);
    }
    for (int m = 0; m < 16; m++) {
        V16 x = v[2 * m], y = v[2 * m + 1];
        V16 lo = _mm256_unpacklo_epi64(x, y), hi = _mm256_unpackhi_epi64(x, y);
        V16 s = _mm256_add_epi32(lo, hi);
        V16 d = mont32(_mm256_sub_epi32(lo, hi), LD(md_t[1][1][m]));
        v[2 * m] = _mm256_unpacklo_epi64(s, d);
        v[2 * m + 1] = _mm256_unpackhi_epi64(s, d);
    }
    for (int m = 0; m < 16; m++) {
        V16 x = v[2 * m], y = v[2 * m + 1];
        V16 lo = _mm256_permute2x128_si256(x, y, 0x20), hi = _mm256_permute2x128_si256(x, y, 0x31);
        V16 s = _mm256_add_epi32(lo, hi);
        V16 d = mont32(_mm256_sub_epi32(lo, hi), LD(md_t[1][0][m]));
        v[2 * m] = _mm256_permute2x128_si256(s, d, 0x20);
        v[2 * m + 1] = _mm256_permute2x128_si256(s, d, 0x31);
    }
    /* length 8 to 128: group g of the layer with G groups uses -zetas[2G-1-g] */
    for (int span = 1, groups = 16; span <= 16; span <<= 1, groups >>= 1) {
        int g = 0;
        for (int base = 0; base < 32; base += 2 * span, g++) {
            V16 z = _mm256_set1_epi32(-md_zetas[2 * groups - 1 - g]);
            for (int j = base; j < base + span; j++) {
                V16 t = v[j];
                v[j] = _mm256_add_epi32(t, v[j + span]);
                v[j + span] = mont32(_mm256_sub_epi32(t, v[j + span]), z);
            }
        }
    }
    V16 sc = _mm256_set1_epi32(md_scale);
    for (int i = 0; i < 32; i++) ST(a + 8 * i, mont32(v[i], sc));
}

__attribute__((target("avx2")))
void pelagic_mldsa_pointwise_acc(int *acc, const int *a, const int *b) {
    for (int i = 0; i < 32; i++)
        ST(acc + 8 * i, _mm256_add_epi32(LD(acc + 8 * i), mont32(LD(a + 8 * i), LD(b + 8 * i))));
}

/* Four SHAKE256 outputs of prefix || tail_l, one lane each, outlen bytes
   written at out + stride * lane. prefixlen + 2 must be below the rate. */
__attribute__((target("avx2")))
void pelagic_shake256_x4(unsigned char *out, size_t stride, const unsigned char *prefix, size_t prefixlen,
                         const unsigned char *tails, size_t outlen) {
    unsigned char in_[4][136];
    const unsigned char *in[4];
    for (int l = 0; l < 4; l++) {
        memcpy(in_[l], prefix, prefixlen);
        in_[l][prefixlen] = tails[2 * l];
        in_[l][prefixlen + 1] = tails[2 * l + 1];
        in[l] = in_[l];
    }
    __m256i s[25];
    shake4_absorb_once(s, 136, in, prefixlen + 2);
    unsigned char blk[4][136];
    unsigned char *bp[4] = {blk[0], blk[1], blk[2], blk[3]};
    for (size_t done = 0; done < outlen; done += 136) {
        shake4_squeeze_block(s, 136, bp);
        size_t n = outlen - done < 136 ? outlen - done : 136;
        for (int l = 0; l < 4; l++) memcpy(out + stride * l + done, blk[l], n);
    }
}

/* Four ExpandA entries: SHAKE128(rho || b0 || b1), 23-bit rejection. */
__attribute__((target("avx2")))
void pelagic_mldsa_sample_a4(int *out, const unsigned char *rho, const unsigned char *ij) {
    unsigned char seed[4][34];
    const unsigned char *in[4];
    for (int l = 0; l < 4; l++) {
        memcpy(seed[l], rho, 32);
        seed[l][32] = ij[2 * l];
        seed[l][33] = ij[2 * l + 1];
        in[l] = seed[l];
    }
    __m256i s[25];
    shake4_absorb_once(s, 168, in, 34);
    int n[4] = {0, 0, 0, 0};
    unsigned char buf[4][168];
    unsigned char *bp[4] = {buf[0], buf[1], buf[2], buf[3]};
    while (n[0] < 256 || n[1] < 256 || n[2] < 256 || n[3] < 256) {
        shake4_squeeze_block(s, 168, bp);
        for (int l = 0; l < 4; l++) {
            for (int pos = 0; pos < 168 && n[l] < 256; pos += 3) {
                int z = buf[l][pos] | (buf[l][pos + 1] << 8) | ((buf[l][pos + 2] & 0x7f) << 16);
                if (z < 8380417) out[256 * l + n[l]++] = z;
            }
        }
    }
}

/* One Keccak-f[1600] round on 25 lanes held in locals; chi uses and-not, which
   the compiler turns into andn when BMI1 is enabled for the function. */
#define KROL(x, n) (((x) << (n)) | ((x) >> (64 - (n))))
#define KROUND(A, E, RC) do { \
    u64 c0 = A[0] ^ A[5] ^ A[10] ^ A[15] ^ A[20]; \
    u64 c1 = A[1] ^ A[6] ^ A[11] ^ A[16] ^ A[21]; \
    u64 c2 = A[2] ^ A[7] ^ A[12] ^ A[17] ^ A[22]; \
    u64 c3 = A[3] ^ A[8] ^ A[13] ^ A[18] ^ A[23]; \
    u64 c4 = A[4] ^ A[9] ^ A[14] ^ A[19] ^ A[24]; \
    u64 d0 = c4 ^ KROL(c1, 1); \
    u64 d1 = c0 ^ KROL(c2, 1); \
    u64 d2 = c1 ^ KROL(c3, 1); \
    u64 d3 = c2 ^ KROL(c4, 1); \
    u64 d4 = c3 ^ KROL(c0, 1); \
    u64 b0 = A[0] ^ d0; \
    u64 b10 = KROL(A[1] ^ d1, 1); \
    u64 b20 = KROL(A[2] ^ d2, 62); \
    u64 b5 = KROL(A[3] ^ d3, 28); \
    u64 b15 = KROL(A[4] ^ d4, 27); \
    u64 b16 = KROL(A[5] ^ d0, 36); \
    u64 b1 = KROL(A[6] ^ d1, 44); \
    u64 b11 = KROL(A[7] ^ d2, 6); \
    u64 b21 = KROL(A[8] ^ d3, 55); \
    u64 b6 = KROL(A[9] ^ d4, 20); \
    u64 b7 = KROL(A[10] ^ d0, 3); \
    u64 b17 = KROL(A[11] ^ d1, 10); \
    u64 b2 = KROL(A[12] ^ d2, 43); \
    u64 b12 = KROL(A[13] ^ d3, 25); \
    u64 b22 = KROL(A[14] ^ d4, 39); \
    u64 b23 = KROL(A[15] ^ d0, 41); \
    u64 b8 = KROL(A[16] ^ d1, 45); \
    u64 b18 = KROL(A[17] ^ d2, 15); \
    u64 b3 = KROL(A[18] ^ d3, 21); \
    u64 b13 = KROL(A[19] ^ d4, 8); \
    u64 b14 = KROL(A[20] ^ d0, 18); \
    u64 b24 = KROL(A[21] ^ d1, 2); \
    u64 b9 = KROL(A[22] ^ d2, 61); \
    u64 b19 = KROL(A[23] ^ d3, 56); \
    u64 b4 = KROL(A[24] ^ d4, 14); \
    E[0] = b0 ^ (~b1 & b2); \
    E[1] = b1 ^ (~b2 & b3); \
    E[2] = b2 ^ (~b3 & b4); \
    E[3] = b3 ^ (~b4 & b0); \
    E[4] = b4 ^ (~b0 & b1); \
    E[5] = b5 ^ (~b6 & b7); \
    E[6] = b6 ^ (~b7 & b8); \
    E[7] = b7 ^ (~b8 & b9); \
    E[8] = b8 ^ (~b9 & b5); \
    E[9] = b9 ^ (~b5 & b6); \
    E[10] = b10 ^ (~b11 & b12); \
    E[11] = b11 ^ (~b12 & b13); \
    E[12] = b12 ^ (~b13 & b14); \
    E[13] = b13 ^ (~b14 & b10); \
    E[14] = b14 ^ (~b10 & b11); \
    E[15] = b15 ^ (~b16 & b17); \
    E[16] = b16 ^ (~b17 & b18); \
    E[17] = b17 ^ (~b18 & b19); \
    E[18] = b18 ^ (~b19 & b15); \
    E[19] = b19 ^ (~b15 & b16); \
    E[20] = b20 ^ (~b21 & b22); \
    E[21] = b21 ^ (~b22 & b23); \
    E[22] = b22 ^ (~b23 & b24); \
    E[23] = b23 ^ (~b24 & b20); \
    E[24] = b24 ^ (~b20 & b21); \
    E[0] ^= (RC); \
} while (0)

static const unsigned long long keccak_rc_s[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

/* Keccak-f[1600] on the lanes in a, two rounds per pass between two arrays. */
__attribute__((target("bmi,bmi2"), always_inline)) static inline void keccak_perm(u64 *a) {
    u64 e[25];
    for (int r = 0; r < 24; r += 2) {
        KROUND(a, e, keccak_rc_s[r]);
        KROUND(e, a, keccak_rc_s[r + 1]);
    }
}

__attribute__((target("bmi,bmi2")))
void pelagic_keccak_f1600(unsigned long long *st) {
    u64 a[25];
    memcpy(a, st, sizeof a);
    keccak_perm(a);
    memcpy(st, a, sizeof a);
}

/* Absorb nblocks whole blocks of rate bytes: xor into the state, permute. */
__attribute__((target("bmi,bmi2")))
void pelagic_keccak_absorb(unsigned long long *st, const unsigned char *data, size_t nblocks, size_t rate) {
    u64 a[25];
    memcpy(a, st, sizeof a);
    for (size_t b = 0; b < nblocks; b++) {
        for (size_t i = 0; i < rate / 8; i++) {
            u64 w;
            memcpy(&w, data + 8 * i, 8);
            a[i] ^= w;
        }
        keccak_perm(a);
        data += rate;
    }
    memcpy(st, a, sizeof a);
}

/* AES-CTR with VAES: two blocks per 256-bit round instruction, 16 blocks per
   pass. Same contract as pelagic_aes_ctr; len must be a multiple of 256 here
   and the caller handles the rest with the 128-bit routine. */
__attribute__((target("avx2,vaes")))
void pelagic_aes_ctr_vaes(const unsigned char *rk, int nr, const unsigned char *iv12,
                          unsigned int counter, const unsigned char *in, unsigned char *out, size_t len) {
    __m256i key[15];
    for (int i = 0; i <= nr; i++) key[i] = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)(rk + 16 * i)));
    unsigned int iv0, iv1, iv2;
    memcpy(&iv0, iv12, 4); memcpy(&iv1, iv12 + 4, 4); memcpy(&iv2, iv12 + 8, 4);
    __m256i base = _mm256_set_epi32(0, (int)iv2, (int)iv1, (int)iv0, 0, (int)iv2, (int)iv1, (int)iv0);
    while (len >= 256) {
        __m256i s[8];
        for (int j = 0; j < 8; j++) {
            unsigned int c0 = __builtin_bswap32(counter + 2 * j), c1 = __builtin_bswap32(counter + 2 * j + 1);
            __m256i ctr = _mm256_or_si256(base, _mm256_set_epi32((int)c1, 0, 0, 0, (int)c0, 0, 0, 0));
            s[j] = _mm256_xor_si256(ctr, key[0]);
        }
        for (int r = 1; r < nr; r++) {
            for (int j = 0; j < 8; j++) s[j] = _mm256_aesenc_epi128(s[j], key[r]);
        }
        for (int j = 0; j < 8; j++) {
            s[j] = _mm256_aesenclast_epi128(s[j], key[nr]);
            _mm256_storeu_si256((__m256i *)(out + 32 * j), _mm256_xor_si256(s[j], _mm256_loadu_si256((const __m256i *)(in + 32 * j))));
        }
        in += 256; out += 256; len -= 256; counter += 16;
    }
}

/* Counter mode and GHASH in one pass over 128-byte chunks: the keystream of a
   chunk is produced, the data is xored, and the ciphertext (the output when
   encrypting, the input when decrypting) is folded into y with eight-block
   aggregation, so the two units overlap. len is a multiple of 128; y is in
   ordinary GCM byte order; htab holds H^1 .. H^8. */
void pelagic_gcm_crypt(const unsigned char *rk, int nr, const unsigned char *iv12, unsigned int counter,
                       const unsigned char *htab, unsigned char *y, const unsigned char *in, unsigned char *out,
                       size_t len, int encrypt) {
    v2 key[15];
    for (int i = 0; i <= nr; i++) key[i] = LOAD(rk + 16 * i);
    typedef unsigned int v4u __attribute__((vector_size(16)));
    unsigned int iv0, iv1, iv2;
    memcpy(&iv0, iv12, 4); memcpy(&iv1, iv12 + 4, 4); memcpy(&iv2, iv12 + 8, 4);
    v2 m = LOAD(bswap_mask);
    v2 hp[8];
    for (int i = 0; i < 8; i++) hp[i] = LOAD(htab + 16 * i);
    v2 acc = LOAD(y);
    PSHUFB(acc, m);
    while (len >= 128) {
        v2 sk[8];
        for (int j = 0; j < 8; j++) {
            v4u c = {iv0, iv1, iv2, __builtin_bswap32(counter + j)};
            sk[j] = (v2)c ^ key[0];
        }
        for (int r = 1; r < nr; r++) {
            v2 k = key[r];
            AESENC(sk[0], k); AESENC(sk[1], k); AESENC(sk[2], k); AESENC(sk[3], k);
            AESENC(sk[4], k); AESENC(sk[5], k); AESENC(sk[6], k); AESENC(sk[7], k);
        }
        v2 kl = key[nr];
        v2 x[8];
        for (int j = 0; j < 8; j++) {
            AESENCLAST(sk[j], kl);
            v2 d = LOAD(in + 16 * j);
            v2 o = sk[j] ^ d;
            STORE(out + 16 * j, o);
            x[j] = encrypt ? o : d;
            PSHUFB(x[j], m);
        }
        x[0] ^= acc;
        v2 lo = {0, 0}, mid = {0, 0}, hi = {0, 0};
        for (int j = 0; j < 8; j++) mul_acc(x[j], hp[7 - j], &lo, &mid, &hi);
        acc = reduce(lo, mid, hi);
        in += 128; out += 128; len -= 128; counter += 8;
    }
    PSHUFB(acc, m);
    STORE(y, acc);
}

/* The reduction of reduce() written with intrinsics so that it is VEX-encoded
   next to 256-bit code. */
__attribute__((target("avx2,pclmul,ssse3"))) static inline __m128i reduce_vex(__m128i lo, __m128i mid, __m128i hi) {
    lo = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
    hi = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));
    __m128i a = _mm_srli_epi32(lo, 31), b = _mm_srli_epi32(hi, 31);
    lo = _mm_slli_epi32(lo, 1);
    hi = _mm_slli_epi32(hi, 1);
    __m128i c = _mm_srli_si128(a, 12);
    b = _mm_slli_si128(b, 4);
    a = _mm_slli_si128(a, 4);
    lo = _mm_or_si128(lo, a);
    hi = _mm_or_si128(_mm_or_si128(hi, b), c);
    __m128i x = _mm_xor_si128(_mm_xor_si128(_mm_slli_epi32(lo, 31), _mm_slli_epi32(lo, 30)), _mm_slli_epi32(lo, 25));
    __m128i y2 = _mm_srli_si128(x, 4);
    lo = _mm_xor_si128(lo, _mm_slli_si128(x, 12));
    __m128i p = _mm_xor_si128(_mm_xor_si128(_mm_srli_epi32(lo, 1), _mm_srli_epi32(lo, 2)), _mm_srli_epi32(lo, 7));
    p = _mm_xor_si128(p, y2);
    lo = _mm_xor_si128(lo, p);
    return _mm_xor_si128(hi, lo);
}

/* The fused counter mode and GHASH pass with 256-bit VAES and VPCLMULQDQ: two
   blocks per instruction, 128 bytes per pass. Each vector carries blocks 2j
   and 2j+1, multiplied by H^(8-2j) and H^(7-2j); the two halves of the three
   partial products are folded before the single reduction. */
__attribute__((target("avx2,vaes,vpclmulqdq,pclmul,ssse3")))
void pelagic_gcm_crypt_vaes(const unsigned char *rk, int nr, const unsigned char *iv12, unsigned int counter,
                            const unsigned char *htab, unsigned char *y, const unsigned char *in, unsigned char *out,
                            size_t len, int encrypt) {
    __m256i key[15];
    for (int i = 0; i <= nr; i++) key[i] = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)(rk + 16 * i)));
    unsigned int iv0, iv1, iv2;
    memcpy(&iv0, iv12, 4); memcpy(&iv1, iv12 + 4, 4); memcpy(&iv2, iv12 + 8, 4);
    const __m256i base = _mm256_set_epi32(0, (int)iv2, (int)iv1, (int)iv0, 0, (int)iv2, (int)iv1, (int)iv0);
    const __m256i m = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)bswap_mask));
    __m128i hp[8];
    for (int i = 0; i < 8; i++) hp[i] = _mm_loadu_si128((const __m128i *)(htab + 16 * i));
    __m256i hp2[4];
    for (int j = 0; j < 4; j++) hp2[j] = _mm256_set_m128i(hp[6 - 2 * j], hp[7 - 2 * j]);
    __m128i acc = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)y), _mm256_castsi256_si128(m));
    while (len >= 128) {
        __m256i s[4], x[4];
        for (int j = 0; j < 4; j++) {
            unsigned int c0 = __builtin_bswap32(counter + 2 * j), c1 = __builtin_bswap32(counter + 2 * j + 1);
            s[j] = _mm256_xor_si256(_mm256_or_si256(base, _mm256_set_epi32((int)c1, 0, 0, 0, (int)c0, 0, 0, 0)), key[0]);
        }
        for (int r = 1; r < nr; r++)
            for (int j = 0; j < 4; j++) s[j] = _mm256_aesenc_epi128(s[j], key[r]);
        for (int j = 0; j < 4; j++) {
            s[j] = _mm256_aesenclast_epi128(s[j], key[nr]);
            __m256i d = _mm256_loadu_si256((const __m256i *)(in + 32 * j));
            __m256i o = _mm256_xor_si256(s[j], d);
            _mm256_storeu_si256((__m256i *)(out + 32 * j), o);
            x[j] = _mm256_shuffle_epi8(encrypt ? o : d, m);
        }
        x[0] = _mm256_xor_si256(x[0], _mm256_zextsi128_si256(acc));
        __m256i lo = _mm256_setzero_si256(), mid = _mm256_setzero_si256(), hi = _mm256_setzero_si256();
        for (int j = 0; j < 4; j++) {
            lo = _mm256_xor_si256(lo, _mm256_clmulepi64_epi128(x[j], hp2[j], 0x00));
            hi = _mm256_xor_si256(hi, _mm256_clmulepi64_epi128(x[j], hp2[j], 0x11));
            mid = _mm256_xor_si256(mid, _mm256_xor_si256(_mm256_clmulepi64_epi128(x[j], hp2[j], 0x10),
                                                         _mm256_clmulepi64_epi128(x[j], hp2[j], 0x01)));
        }
        acc = reduce_vex(_mm_xor_si128(_mm256_castsi256_si128(lo), _mm256_extracti128_si256(lo, 1)),
                         _mm_xor_si128(_mm256_castsi256_si128(mid), _mm256_extracti128_si256(mid, 1)),
                         _mm_xor_si128(_mm256_castsi256_si128(hi), _mm256_extracti128_si256(hi, 1)));
        in += 128; out += 128; len -= 128; counter += 8;
    }
    _mm_storeu_si128((__m128i *)y, _mm_shuffle_epi8(acc, _mm256_castsi256_si128(m)));
}

#include <immintrin.h>
#include <stdint.h>

static const uint64_t sha512_k[80] __attribute__((aligned(16))) = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL,
    0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL,
    0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL,
    0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL,
    0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL,
    0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL,
    0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL,
    0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL,
    0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL,
    0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL,
    0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL,
    0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL,
    0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL,
    0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL,
    0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL,
    0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL,
    0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL,
    0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL,
    0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL,
    0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

#define R64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))
#define S512_0(x) (R64(x, 28) ^ R64(x, 34) ^ R64(x, 39))
#define S512_1(x) (R64(x, 14) ^ R64(x, 18) ^ R64(x, 41))

#define VR64(x, n) _mm_or_si128(_mm_srli_epi64(x, n), _mm_slli_epi64(x, 64 - (n)))

#define SHA512_ROUND(a, b, c, d, e, f, g, h, i) do { \
    uint64_t t1 = S512_1(e) + ((h + kw[i]) + (g ^ (e & (f ^ g)))); \
    uint64_t t2 = S512_0(a) + ((a & b) | (c & (a | b))); \
    d += t1; h = t1 + t2; } while (0)

#define SCHED(i) do { \
    __m128i x = _mm_loadu_si128((const __m128i *)(w + (i) - 15)); \
    __m128i y = _mm_loadu_si128((const __m128i *)(w + (i) - 2)); \
    __m128i s0 = _mm_xor_si128(_mm_xor_si128(VR64(x, 1), VR64(x, 8)), _mm_srli_epi64(x, 7)); \
    __m128i s1 = _mm_xor_si128(_mm_xor_si128(VR64(y, 19), VR64(y, 61)), _mm_srli_epi64(y, 6)); \
    __m128i r = _mm_add_epi64(_mm_add_epi64(_mm_loadu_si128((const __m128i *)(w + (i) - 16)), s0), \
                              _mm_add_epi64(_mm_loadu_si128((const __m128i *)(w + (i) - 7)), s1)); \
    _mm_store_si128((__m128i *)(w + (i)), r); \
    _mm_store_si128((__m128i *)(kw + (i)), _mm_add_epi64(r, _mm_load_si128((const __m128i *)(sha512_k + (i))))); \
} while (0)

__attribute__((target("bmi,bmi2")))
void pelagic_sha512_blocks(uint64_t *st, const unsigned char *data, size_t nblocks) {
    uint64_t a = st[0], b = st[1], c = st[2], d = st[3];
    uint64_t e = st[4], f = st[5], g = st[6], h = st[7];
    uint64_t w[80] __attribute__((aligned(16)));
    uint64_t kw[80] __attribute__((aligned(16)));
    while (nblocks--) {
        uint64_t sa = a, sb = b, sc = c, sd = d, se = e, sf = f, sg = g, sh = h;
        for (int i = 0; i < 16; i++) {
            uint64_t x;
            memcpy(&x, data + 8 * i, 8);
            w[i] = __builtin_bswap64(x);
            kw[i] = w[i] + sha512_k[i];
        }
        SCHED(16);
        SHA512_ROUND(a, b, c, d, e, f, g, h, 0);
        SHA512_ROUND(h, a, b, c, d, e, f, g, 1);
        SCHED(18);
        SHA512_ROUND(g, h, a, b, c, d, e, f, 2);
        SHA512_ROUND(f, g, h, a, b, c, d, e, 3);
        SCHED(20);
        SHA512_ROUND(e, f, g, h, a, b, c, d, 4);
        SHA512_ROUND(d, e, f, g, h, a, b, c, 5);
        SCHED(22);
        SHA512_ROUND(c, d, e, f, g, h, a, b, 6);
        SHA512_ROUND(b, c, d, e, f, g, h, a, 7);
        SCHED(24);
        SHA512_ROUND(a, b, c, d, e, f, g, h, 8);
        SHA512_ROUND(h, a, b, c, d, e, f, g, 9);
        SCHED(26);
        SHA512_ROUND(g, h, a, b, c, d, e, f, 10);
        SHA512_ROUND(f, g, h, a, b, c, d, e, 11);
        SCHED(28);
        SHA512_ROUND(e, f, g, h, a, b, c, d, 12);
        SHA512_ROUND(d, e, f, g, h, a, b, c, 13);
        SCHED(30);
        SHA512_ROUND(c, d, e, f, g, h, a, b, 14);
        SHA512_ROUND(b, c, d, e, f, g, h, a, 15);
        SCHED(32);
        SHA512_ROUND(a, b, c, d, e, f, g, h, 16);
        SHA512_ROUND(h, a, b, c, d, e, f, g, 17);
        SCHED(34);
        SHA512_ROUND(g, h, a, b, c, d, e, f, 18);
        SHA512_ROUND(f, g, h, a, b, c, d, e, 19);
        SCHED(36);
        SHA512_ROUND(e, f, g, h, a, b, c, d, 20);
        SHA512_ROUND(d, e, f, g, h, a, b, c, 21);
        SCHED(38);
        SHA512_ROUND(c, d, e, f, g, h, a, b, 22);
        SHA512_ROUND(b, c, d, e, f, g, h, a, 23);
        SCHED(40);
        SHA512_ROUND(a, b, c, d, e, f, g, h, 24);
        SHA512_ROUND(h, a, b, c, d, e, f, g, 25);
        SCHED(42);
        SHA512_ROUND(g, h, a, b, c, d, e, f, 26);
        SHA512_ROUND(f, g, h, a, b, c, d, e, 27);
        SCHED(44);
        SHA512_ROUND(e, f, g, h, a, b, c, d, 28);
        SHA512_ROUND(d, e, f, g, h, a, b, c, 29);
        SCHED(46);
        SHA512_ROUND(c, d, e, f, g, h, a, b, 30);
        SHA512_ROUND(b, c, d, e, f, g, h, a, 31);
        SCHED(48);
        SHA512_ROUND(a, b, c, d, e, f, g, h, 32);
        SHA512_ROUND(h, a, b, c, d, e, f, g, 33);
        SCHED(50);
        SHA512_ROUND(g, h, a, b, c, d, e, f, 34);
        SHA512_ROUND(f, g, h, a, b, c, d, e, 35);
        SCHED(52);
        SHA512_ROUND(e, f, g, h, a, b, c, d, 36);
        SHA512_ROUND(d, e, f, g, h, a, b, c, 37);
        SCHED(54);
        SHA512_ROUND(c, d, e, f, g, h, a, b, 38);
        SHA512_ROUND(b, c, d, e, f, g, h, a, 39);
        SCHED(56);
        SHA512_ROUND(a, b, c, d, e, f, g, h, 40);
        SHA512_ROUND(h, a, b, c, d, e, f, g, 41);
        SCHED(58);
        SHA512_ROUND(g, h, a, b, c, d, e, f, 42);
        SHA512_ROUND(f, g, h, a, b, c, d, e, 43);
        SCHED(60);
        SHA512_ROUND(e, f, g, h, a, b, c, d, 44);
        SHA512_ROUND(d, e, f, g, h, a, b, c, 45);
        SCHED(62);
        SHA512_ROUND(c, d, e, f, g, h, a, b, 46);
        SHA512_ROUND(b, c, d, e, f, g, h, a, 47);
        SCHED(64);
        SHA512_ROUND(a, b, c, d, e, f, g, h, 48);
        SHA512_ROUND(h, a, b, c, d, e, f, g, 49);
        SCHED(66);
        SHA512_ROUND(g, h, a, b, c, d, e, f, 50);
        SHA512_ROUND(f, g, h, a, b, c, d, e, 51);
        SCHED(68);
        SHA512_ROUND(e, f, g, h, a, b, c, d, 52);
        SHA512_ROUND(d, e, f, g, h, a, b, c, 53);
        SCHED(70);
        SHA512_ROUND(c, d, e, f, g, h, a, b, 54);
        SHA512_ROUND(b, c, d, e, f, g, h, a, 55);
        SCHED(72);
        SHA512_ROUND(a, b, c, d, e, f, g, h, 56);
        SHA512_ROUND(h, a, b, c, d, e, f, g, 57);
        SCHED(74);
        SHA512_ROUND(g, h, a, b, c, d, e, f, 58);
        SHA512_ROUND(f, g, h, a, b, c, d, e, 59);
        SCHED(76);
        SHA512_ROUND(e, f, g, h, a, b, c, d, 60);
        SHA512_ROUND(d, e, f, g, h, a, b, c, 61);
        SCHED(78);
        SHA512_ROUND(c, d, e, f, g, h, a, b, 62);
        SHA512_ROUND(b, c, d, e, f, g, h, a, 63);
        SHA512_ROUND(a, b, c, d, e, f, g, h, 64);
        SHA512_ROUND(h, a, b, c, d, e, f, g, 65);
        SHA512_ROUND(g, h, a, b, c, d, e, f, 66);
        SHA512_ROUND(f, g, h, a, b, c, d, e, 67);
        SHA512_ROUND(e, f, g, h, a, b, c, d, 68);
        SHA512_ROUND(d, e, f, g, h, a, b, c, 69);
        SHA512_ROUND(c, d, e, f, g, h, a, b, 70);
        SHA512_ROUND(b, c, d, e, f, g, h, a, 71);
        SHA512_ROUND(a, b, c, d, e, f, g, h, 72);
        SHA512_ROUND(h, a, b, c, d, e, f, g, 73);
        SHA512_ROUND(g, h, a, b, c, d, e, f, 74);
        SHA512_ROUND(f, g, h, a, b, c, d, e, 75);
        SHA512_ROUND(e, f, g, h, a, b, c, d, 76);
        SHA512_ROUND(d, e, f, g, h, a, b, c, 77);
        SHA512_ROUND(c, d, e, f, g, h, a, b, 78);
        SHA512_ROUND(b, c, d, e, f, g, h, a, 79);
        a += sa; b += sb; c += sc; d += sd; e += se; f += sf; g += sg; h += sh;
        data += 128;
    }
    st[0] = a; st[1] = b; st[2] = c; st[3] = d;
    st[4] = e; st[5] = f; st[6] = g; st[7] = h;
}
