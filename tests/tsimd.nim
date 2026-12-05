## The assembly fast paths against the Nim implementations. Build with
## -d:pelagicSimd; without it there is nothing to compare and the test says so.
## Every size around the block and unrolling boundaries is covered, with
## unaligned inputs, because the fast paths process 4, 8 or 32 blocks per pass.
import std/random
import ../src/pelagic/[simd, aes, chacha20poly1305, sha2, x25519, ed25519, mlkem, mldsa, blake2, keccak]

when not simdBuild:
  echo "SKIP: built without -d:pelagicSimd"
else:
  var rng = initRand(4242)

  proc rnd(n: int): seq[byte] =
    result = newSeq[byte](n)
    for b in result.mitems: b = byte(rng.rand(255))

  template both(expr: untyped): untyped =
    ## The value of `expr` with the fast paths on, then off.
    simdDisabled = false
    let fast = expr
    simdDisabled = true
    let slow = expr
    simdDisabled = false
    doAssert fast == slow, "fast path differs from the Nim implementation: " & astToStr(expr)

  doAssert hasFeatures(0)
  echo "features: ", cpuFeatures
  var cases = 0
  var lengths: seq[int]
  for n in 0 .. 140: lengths.add n
  for n in [255, 256, 257, 511, 512, 513, 1023, 1024, 1025, 4096, 8191, 8192, 8193, 70000]: lengths.add n

  for n in lengths:
    let data = rnd(n)
    let off = rng.rand(3)
    let padded = rnd(off) & data
    let view = padded[off .. ^1]
    if hasFeatures(FeatSha or FeatSsse3 or FeatSse41):
      both(sha256(view))
      both(sha512(view))
      both(sha384(view))
      both(sha224(view))
      inc cases
    if hasFeatures(FeatAvx2):
      let key = rnd(32)
      let nonce = rnd(12)
      let startCtr = uint32(rng.rand(1000))
      both(chacha20Xor(key, nonce, view, startCtr))
      both(chacha20Xor(key, nonce, view, 0xfffffff0'u32))
      inc cases
    both(blake2b(view))
    let b2key = rnd(rng.rand(64))
    both(blake2b(view, 32, b2key))
    both(sha3_256(view))
    both(sha3_512(view))
    let shakeLen = rng.rand(300) + 1
    both(shake128(view, shakeLen))
    both(shake256(view, shakeLen))
    cases += 5
    let key = rnd(32)
    let nonce = rnd(12)
    both(poly1305(key, view))
    let sealAad = rnd(rng.rand(40))
    both(seal(key, nonce, view, sealAad))
    inc cases
    if hasFeatures(FeatAes or FeatPclmul or FeatSsse3 or FeatSse41):
      for keyLen in [16, 24, 32]:
        let k = expandKey(rnd(keyLen))
        let aad = rnd(rng.rand(70))
        both(gcmSeal(k, nonce, view, aad))
        let sealed = gcmSeal(k, nonce, view, aad)
        both(gcmOpen(k, nonce, sealed, aad))
        var bad = sealed
        bad[rng.rand(bad.len - 1)] = bad[rng.rand(bad.len - 1)] xor 1
        var outcomes = 0
        for off in [false, true]:
          simdDisabled = off
          try:
            discard gcmOpen(k, nonce, bad, aad)
            outcomes = outcomes * 2 + 1
          except AeadError:
            outcomes = outcomes * 2
        simdDisabled = false
        doAssert outcomes == 0 or outcomes == 3, "tampered message accepted by only one path"
        let longNonce = rnd(rng.rand(40) + 1)
        both(gcmSeal(k, longNonce, view, aad))
        both(ecbEncrypt(k, view[0 ..< n - n mod 16]))
        inc cases
  if hasFeatures(0):
    for i in 0 ..< 400:
      let sc = rnd(32)
      var pt = rnd(32)
      if i mod 7 == 0: pt = newSeq[byte](32)
      if i mod 11 == 0:
        for j in 0 ..< 32: pt[j] = 0xff
      both(x25519(sc, pt))
      inc cases
  if hasFeatures(0):
    for i in 0 ..< 60:
      let seed = rnd(32)
      let msg = rnd(rng.rand(300))
      both(publicKey(seed))
      both(sign(seed, msg))
      let pk = publicKey(seed)
      var sig = sign(seed, msg)
      both(verify(pk, msg, sig))
      sig[rng.rand(63)] = byte(rng.rand(255))
      both(verify(pk, msg, sig))
      both(verify(rnd(32), msg, sig))
      cases += 5
  if hasFeatures(FeatAvx2):
    for p in [MlKem512, MlKem768, MlKem1024]:
      for i in 0 ..< 25:
        let d = rnd(32)
        let z = rnd(32)
        let m = rnd(32)
        both(keyGenDerand(p, d, z))
        let (ek, dk) = keyGenDerand(p, d, z)
        both(encapsDerand(p, ek, m))
        var (ct, _) = encapsDerand(p, ek, m)
        both(decaps(p, dk, ct))
        ct[rng.rand(ct.len - 1)] = byte(rng.rand(255))
        both(decaps(p, dk, ct))
        cases += 4
  if hasFeatures(FeatAvx2):
    for p in [MlDsa44, MlDsa65, MlDsa87]:
      for i in 0 ..< 8:
        let xi = rnd(32)
        let msg = rnd(rng.rand(200))
        let ctx = rnd(rng.rand(20))
        let rndSeed = rnd(32)
        both(keyGenDerand(p, xi))
        let (pk, sk) = keyGenDerand(p, xi)
        both(signDerand(p, sk, msg, ctx, rndSeed))
        var sig = signDerand(p, sk, msg, ctx, rndSeed)
        both(verify(p, pk, msg, sig, ctx))
        sig[rng.rand(sig.len - 1)] = byte(rng.rand(255))
        both(verify(p, pk, msg, sig, ctx))
        cases += 4
  echo "OK: ", cases, " size and key combinations match between the fast paths and Nim"
