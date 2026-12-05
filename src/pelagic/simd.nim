## Optional x86-64 fast paths, enabled with -d:pelagicSimd. The routines are
## inline assembly in native/x86.c; without the flag nothing here is compiled
## and every algorithm runs its Nim implementation, which is also the
## reference the tests compare the fast paths against. A routine is used only
## when the processor reports the instructions it needs.

const
  simdBuild* = defined(pelagicSimd) and defined(amd64) and (defined(gcc) or defined(clang))
  FeatAes* = 1
  FeatPclmul* = 2
  FeatSsse3* = 4
  FeatSse41* = 8
  FeatSha* = 16
  FeatAvx2* = 32
  FeatBmi* = 64
  FeatVaes* = 128
  FeatVpclmul* = 256

when simdBuild:
  {.compile: "native/x86.c".}

  proc cpuFeaturesRaw(): cint {.importc: "pelagic_cpu_features", cdecl.}

  proc aesCtrRaw*(rk: pointer, nr: cint, iv12: pointer, counter: cuint,
                  input, output: pointer, len: csize_t)
    {.importc: "pelagic_aes_ctr", cdecl, noSideEffect.}
  proc aesBlockRaw*(rk: pointer, nr: cint, input, output: pointer)
    {.importc: "pelagic_aes_block", cdecl, noSideEffect.}
  proc ghashInitRaw*(h, htab: pointer) {.importc: "pelagic_ghash_init", cdecl, noSideEffect.}
  proc ghashBlocksRaw*(y, htab, data: pointer, nblocks: csize_t)
    {.importc: "pelagic_ghash_blocks", cdecl, noSideEffect.}

  proc sha512BlocksRaw*(state, data: pointer, nblocks: csize_t)
    {.importc: "pelagic_sha512_blocks", cdecl, noSideEffect.}
  proc shaBlocksRaw*(state, data: pointer, nblocks: csize_t)
    {.importc: "pelagic_sha256_blocks", cdecl, noSideEffect.}

  proc chachaAvx2Raw*(state, input, output: pointer, len: csize_t): csize_t
    {.importc: "pelagic_chacha20_avx2", cdecl, noSideEffect.}

  proc polyInitRaw*(st, key: pointer) {.importc: "pelagic_poly1305_init", cdecl, noSideEffect.}
  proc polyBlocksRaw*(st, m: pointer, nblocks: csize_t, hibit: culonglong)
    {.importc: "pelagic_poly1305_blocks", cdecl, noSideEffect.}
  proc polyFinishRaw*(st, mac: pointer) {.importc: "pelagic_poly1305_finish", cdecl, noSideEffect.}

  proc x25519Raw*(output, scalar, point: pointer) {.importc: "pelagic_x25519", cdecl, noSideEffect.}

  proc edBaseMultRaw*(output, scalar: pointer) {.importc: "pelagic_ed_base_mult", cdecl, noSideEffect.}
  proc edVerifyPointRaw*(output, pub, k, s: pointer): cint
    {.importc: "pelagic_ed_verify_point", cdecl, noSideEffect.}

  proc mlkemSampleNtt4Raw*(output, rho, ij: pointer)
    {.importc: "pelagic_mlkem_sample_ntt4", cdecl, noSideEffect.}
  proc mlkemPrf4Raw*(output, seed, nonces: pointer, outlen: csize_t)
    {.importc: "pelagic_mlkem_prf4", cdecl, noSideEffect.}

  proc mlkemInitRaw*(zetas: pointer) {.importc: "pelagic_mlkem_init", cdecl.}
  proc mlkemNttRaw*(r: pointer) {.importc: "pelagic_mlkem_ntt", cdecl, noSideEffect.}
  proc mlkemInvNttRaw*(r: pointer) {.importc: "pelagic_mlkem_invntt", cdecl, noSideEffect.}
  proc mlkemBaseMulAccRaw*(r, a, b: pointer) {.importc: "pelagic_mlkem_basemul_acc", cdecl, noSideEffect.}

  proc mldsaInitRaw*(zetas: pointer, scale: cint) {.importc: "pelagic_mldsa_init", cdecl.}
  proc mldsaNttRaw*(a: pointer) {.importc: "pelagic_mldsa_ntt", cdecl, noSideEffect.}
  proc mldsaInvNttRaw*(a: pointer) {.importc: "pelagic_mldsa_invntt", cdecl, noSideEffect.}
  proc mldsaPointwiseAccRaw*(acc, a, b: pointer)
    {.importc: "pelagic_mldsa_pointwise_acc", cdecl, noSideEffect.}

  proc shake256x4Raw*(output: pointer, stride: csize_t, prefix: pointer, prefixLen: csize_t,
                      tails: pointer, outLen: csize_t)
    {.importc: "pelagic_shake256_x4", cdecl, noSideEffect.}
  proc mldsaSampleA4Raw*(output, rho, ij: pointer)
    {.importc: "pelagic_mldsa_sample_a4", cdecl, noSideEffect.}

  proc keccakF1600Raw*(state: pointer) {.importc: "pelagic_keccak_f1600", cdecl, noSideEffect.}

  proc keccakAbsorbRaw*(state, data: pointer, nblocks, rate: csize_t)
    {.importc: "pelagic_keccak_absorb", cdecl, noSideEffect.}

  proc aesCtrVaesRaw*(rk: pointer, nr: cint, iv12: pointer, counter: cuint,
                      input, output: pointer, len: csize_t)
    {.importc: "pelagic_aes_ctr_vaes", cdecl, noSideEffect.}

  proc gcmCryptRaw*(rk: pointer, nr: cint, iv12: pointer, counter: cuint, htab, y, input, output: pointer,
                    len: csize_t, encrypt: cint)
    {.importc: "pelagic_gcm_crypt", cdecl, noSideEffect.}

  proc gcmCryptVaesRaw*(rk: pointer, nr: cint, iv12: pointer, counter: cuint, htab, y, input, output: pointer,
                        len: csize_t, encrypt: cint)
    {.importc: "pelagic_gcm_crypt_vaes", cdecl, noSideEffect.}

  proc edInitRaw() {.importc: "pelagic_ed_init", cdecl.}
  edInitRaw()

  let cpuFeatures* = int(cpuFeaturesRaw())
else:
  const cpuFeatures* = 0

## Set at run time, for tests that compare both paths on one machine.
var simdDisabled* = false

func simdEnabled*(): bool =
  {.cast(noSideEffect).}:
    not simdDisabled

func hasFeatures*(mask: int): bool =
  when simdBuild:
    {.cast(noSideEffect).}:
      not simdDisabled and (cpuFeatures and mask) == mask
  else:
    false
