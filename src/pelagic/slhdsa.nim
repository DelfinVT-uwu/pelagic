## SLH-DSA (FIPS 205): stateless hash-based signatures, all twelve parameter
## sets. Security rests only on the hash functions, not on lattice or number
## theory assumptions. Written from the standard.
##
## Signing is slow by design (hundreds of thousands to millions of hash calls);
## the "s" sets give small signatures and the "f" sets fast signing.

import ./[keccak, sha2, hmac, entropy, prehash, wipe]
export PreHash

type
  SlhParams* = object
    name*: string
    n*, h, d, hp, a, k, m: int
    shake: bool

  SlhDsaError* = object of CatchableError

  Adrs = array[32, byte]

func params(name: string, n, h, d, a, k, m: int, shake: bool): SlhParams =
  SlhParams(name: name, n: n, h: h, d: d, hp: h div d, a: a, k: k, m: m, shake: shake)

const
  SlhDsaSha2_128s* = params("SLH-DSA-SHA2-128s", 16, 63, 7, 12, 14, 30, false)
  SlhDsaSha2_128f* = params("SLH-DSA-SHA2-128f", 16, 66, 22, 6, 33, 34, false)
  SlhDsaSha2_192s* = params("SLH-DSA-SHA2-192s", 24, 63, 7, 14, 17, 39, false)
  SlhDsaSha2_192f* = params("SLH-DSA-SHA2-192f", 24, 66, 22, 8, 33, 42, false)
  SlhDsaSha2_256s* = params("SLH-DSA-SHA2-256s", 32, 64, 8, 14, 22, 47, false)
  SlhDsaSha2_256f* = params("SLH-DSA-SHA2-256f", 32, 68, 17, 9, 35, 49, false)
  SlhDsaShake_128s* = params("SLH-DSA-SHAKE-128s", 16, 63, 7, 12, 14, 30, true)
  SlhDsaShake_128f* = params("SLH-DSA-SHAKE-128f", 16, 66, 22, 6, 33, 34, true)
  SlhDsaShake_192s* = params("SLH-DSA-SHAKE-192s", 24, 63, 7, 14, 17, 39, true)
  SlhDsaShake_192f* = params("SLH-DSA-SHAKE-192f", 24, 66, 22, 8, 33, 42, true)
  SlhDsaShake_256s* = params("SLH-DSA-SHAKE-256s", 32, 64, 8, 14, 22, 47, true)
  SlhDsaShake_256f* = params("SLH-DSA-SHAKE-256f", 32, 68, 17, 9, 35, 49, true)

  AllSlhDsa* = [SlhDsaSha2_128s, SlhDsaSha2_128f, SlhDsaSha2_192s, SlhDsaSha2_192f,
                SlhDsaSha2_256s, SlhDsaSha2_256f, SlhDsaShake_128s, SlhDsaShake_128f,
                SlhDsaShake_192s, SlhDsaShake_192f, SlhDsaShake_256s, SlhDsaShake_256f]

  Len2 = 3
  LgW = 4
  W = 16

  wotsHash = 0'u32
  wotsPk = 1'u32
  treeNode = 2'u32
  forsTree = 3'u32
  forsRoots = 4'u32
  wotsPrf = 5'u32
  forsPrf = 6'u32

func len1(p: SlhParams): int = 2 * p.n
func wotsLen(p: SlhParams): int = 2 * p.n + Len2
func publicKeyBytes*(p: SlhParams): int = 2 * p.n
func privateKeyBytes*(p: SlhParams): int = 4 * p.n
func signatureBytes*(p: SlhParams): int = p.n * (1 + p.k * (1 + p.a) + p.h + p.d * p.wotsLen)

func putBe32(a: var Adrs, at: int, v: uint32) =
  for i in 0 ..< 4: a[at + i] = byte(v shr (24 - 8 * i))

func getBe32(a: Adrs, at: int): uint32 =
  for i in 0 ..< 4: result = (result shl 8) or uint32(a[at + i])

func setLayer(a: var Adrs, v: int) = putBe32(a, 0, uint32(v))

func setTree(a: var Adrs, v: uint64) =
  for i in 4 ..< 8: a[i] = 0
  for i in 0 ..< 8: a[8 + i] = byte(v shr (56 - 8 * i))

func setTypeAndClear(a: var Adrs, t: uint32) =
  putBe32(a, 16, t)
  for i in 20 ..< 32: a[i] = 0

func setKeyPair(a: var Adrs, v: int) = putBe32(a, 20, uint32(v))
func getKeyPair(a: Adrs): int = int(getBe32(a, 20))
func setChain(a: var Adrs, v: int) = putBe32(a, 24, uint32(v))
func setTreeHeight(a: var Adrs, v: int) = putBe32(a, 24, uint32(v))
func setHash(a: var Adrs, v: int) = putBe32(a, 28, uint32(v))
func setTreeIndex(a: var Adrs, v: int) = putBe32(a, 28, uint32(v))
func getTreeIndex(a: Adrs): int = int(getBe32(a, 28))

func compressed(a: Adrs): array[22, byte] =
  ## ADRSc, used by the SHA-2 instances (FIPS 205, section 11.2).
  result[0] = a[3]
  for i in 0 ..< 8: result[1 + i] = a[8 + i]
  result[9] = a[19]
  for i in 0 ..< 12: result[10 + i] = a[20 + i]

type
  Hasher = object
    p: SlhParams
    pkSeed: seq[byte]
    s256: Sha256     # state after PK.seed padded with zeros to one block
    s512: Sha512
    wide: bool       # categories 3 and 5 use SHA-512 for H and T_l

func initHasher(p: SlhParams, pkSeed: openArray[byte]): Hasher =
  result.p = p
  result.pkSeed = @pkSeed
  result.wide = p.n > 16
  if not p.shake:
    var pad256 = newSeq[byte](64)
    for i in 0 ..< p.n: pad256[i] = pkSeed[i]
    result.s256 = initSha256()
    result.s256.update(pad256)
    if result.wide:
      var pad512 = newSeq[byte](128)
      for i in 0 ..< p.n: pad512[i] = pkSeed[i]
      result.s512 = initSha512()
      result.s512.update(pad512)

func shakeHash(h: Hasher, adrs: Adrs, a: openArray[byte], b: openArray[byte] = []): seq[byte] =
  var xof = initShake256()
  xof.absorb(h.pkSeed)
  xof.absorb(adrs)
  xof.absorb(a)
  xof.absorb(b)
  result = newSeq[byte](h.p.n)
  xof.squeeze(result)

func sha2Small(h: Hasher, adrs: Adrs, a: openArray[byte]): seq[byte] =
  var ctx = h.s256
  ctx.update(compressed(adrs))
  ctx.update(a)
  result = @(ctx.finish())
  result.setLen h.p.n

func sha2Tree(h: Hasher, adrs: Adrs, a, b: openArray[byte]): seq[byte] =
  if h.wide:
    var ctx = h.s512
    ctx.update(compressed(adrs))
    ctx.update(a)
    ctx.update(b)
    result = @(ctx.finish())
  else:
    var ctx = h.s256
    ctx.update(compressed(adrs))
    ctx.update(a)
    ctx.update(b)
    result = @(ctx.finish())
  result.setLen h.p.n

func hashF(h: Hasher, adrs: Adrs, m: openArray[byte]): seq[byte] =
  if h.p.shake: shakeHash(h, adrs, m) else: sha2Small(h, adrs, m)

func hashH(h: Hasher, adrs: Adrs, l, r: openArray[byte]): seq[byte] =
  if h.p.shake: shakeHash(h, adrs, l, r) else: sha2Tree(h, adrs, l, r)

func hashT(h: Hasher, adrs: Adrs, blocks: openArray[byte]): seq[byte] =
  if h.p.shake: shakeHash(h, adrs, blocks) else: sha2Tree(h, adrs, blocks, [])

func prf(h: Hasher, skSeed: openArray[byte], adrs: Adrs): seq[byte] =
  if h.p.shake: shakeHash(h, adrs, skSeed) else: sha2Small(h, adrs, skSeed)

func mgf1(kind: HashKind, seed: openArray[byte], outLen: int): seq[byte] =
  var counter = 0'u32
  while result.len < outLen:
    var input = @seed
    for i in 0 ..< 4: input.add byte(counter shr (24 - 8 * i))
    result.add(if kind == hkSha256: @(sha256(input)) else: @(sha512(input)))
    inc counter
  result.setLen outLen

func prfMsg(p: SlhParams, skPrf, optRand, msg: openArray[byte]): seq[byte] =
  if p.shake:
    var xof = initShake256()
    xof.absorb(skPrf)
    xof.absorb(optRand)
    xof.absorb(msg)
    result = newSeq[byte](p.n)
    xof.squeeze(result)
  else:
    result = hmac(if p.n > 16: hkSha512 else: hkSha256, skPrf, @optRand & @msg)
    result.setLen p.n

func hashMsg(p: SlhParams, r, pkSeed, pkRoot, msg: openArray[byte]): seq[byte] =
  if p.shake:
    var xof = initShake256()
    xof.absorb(r)
    xof.absorb(pkSeed)
    xof.absorb(pkRoot)
    xof.absorb(msg)
    result = newSeq[byte](p.m)
    xof.squeeze(result)
  else:
    let kind = if p.n > 16: hkSha512 else: hkSha256
    let head = @r & @pkSeed
    let inner = if p.n > 16: @(sha512(head & @pkRoot & @msg)) else: @(sha256(head & @pkRoot & @msg))
    result = mgf1(kind, head & inner, p.m)

func base2b(x: openArray[byte], b, outLen: int): seq[int] =
  result = newSeq[int](outLen)
  var inPos = 0
  var bits = 0
  var total = 0'u64
  for o in 0 ..< outLen:
    while bits < b:
      total = (total shl 8) or uint64(x[inPos])
      inc inPos
      bits += 8
    bits -= b
    result[o] = int((total shr bits) and ((1'u64 shl b) - 1))

func chain(h: Hasher, x: seq[byte], start, steps: int, adrs: var Adrs): seq[byte] =
  result = x
  for j in start ..< start + steps:
    adrs.setHash(j)
    result = hashF(h, adrs, result)

func wotsDigits(p: SlhParams, m: openArray[byte]): seq[int] =
  ## Message digits plus the checksum digits (FIPS 205, algorithms 6 and 7).
  result = base2b(m, LgW, p.len1)
  var csum = 0
  for d in result: csum += W - 1 - d
  csum = csum shl ((8 - ((Len2 * LgW) mod 8)) mod 8)
  result.add base2b([byte(csum shr 8), byte(csum and 0xff)], LgW, Len2)

func wotsPkGen(h: Hasher, skSeed: openArray[byte], adrs: var Adrs): seq[byte] =
  var skAdrs = adrs
  skAdrs.setTypeAndClear(wotsPrf)
  skAdrs.setKeyPair(adrs.getKeyPair)
  var tmp: seq[byte]
  for i in 0 ..< h.p.wotsLen:
    skAdrs.setChain(i)
    var sk = prf(h, skSeed, skAdrs)
    adrs.setChain(i)
    tmp.add chain(h, sk, 0, W - 1, adrs)
    wipe(sk)
  var pkAdrs = adrs
  pkAdrs.setTypeAndClear(wotsPk)
  pkAdrs.setKeyPair(adrs.getKeyPair)
  hashT(h, pkAdrs, tmp)

func wotsSign(h: Hasher, m, skSeed: openArray[byte], adrs: var Adrs): seq[byte] =
  let digits = wotsDigits(h.p, m)
  var skAdrs = adrs
  skAdrs.setTypeAndClear(wotsPrf)
  skAdrs.setKeyPair(adrs.getKeyPair)
  for i in 0 ..< h.p.wotsLen:
    skAdrs.setChain(i)
    var sk = prf(h, skSeed, skAdrs)
    adrs.setChain(i)
    result.add chain(h, sk, 0, digits[i], adrs)
    wipe(sk)

func wotsPkFromSig(h: Hasher, sig, m: openArray[byte], adrs: var Adrs): seq[byte] =
  let n = h.p.n
  let digits = wotsDigits(h.p, m)
  var tmp: seq[byte]
  for i in 0 ..< h.p.wotsLen:
    adrs.setChain(i)
    tmp.add chain(h, @(sig.toOpenArray(i * n, i * n + n - 1)), digits[i], W - 1 - digits[i], adrs)
  var pkAdrs = adrs
  pkAdrs.setTypeAndClear(wotsPk)
  pkAdrs.setKeyPair(adrs.getKeyPair)
  hashT(h, pkAdrs, tmp)

func xmssNode(h: Hasher, skSeed: openArray[byte], i, z: int, adrs: var Adrs): seq[byte] =
  if z == 0:
    adrs.setTypeAndClear(wotsHash)
    adrs.setKeyPair(i)
    return wotsPkGen(h, skSeed, adrs)
  let l = xmssNode(h, skSeed, 2 * i, z - 1, adrs)
  let r = xmssNode(h, skSeed, 2 * i + 1, z - 1, adrs)
  adrs.setTypeAndClear(treeNode)
  adrs.setTreeHeight(z)
  adrs.setTreeIndex(i)
  hashH(h, adrs, l, r)

func xmssSign(h: Hasher, m, skSeed: openArray[byte], idx: int, adrs: var Adrs): seq[byte] =
  var auth: seq[byte]
  for j in 0 ..< h.p.hp:
    auth.add xmssNode(h, skSeed, (idx shr j) xor 1, j, adrs)
  adrs.setTypeAndClear(wotsHash)
  adrs.setKeyPair(idx)
  result = wotsSign(h, m, skSeed, adrs)
  result.add auth

func xmssPkFromSig(h: Hasher, idx: int, sig, m: openArray[byte], adrs: var Adrs): seq[byte] =
  let n = h.p.n
  let wl = h.p.wotsLen * n
  adrs.setTypeAndClear(wotsHash)
  adrs.setKeyPair(idx)
  var node = wotsPkFromSig(h, sig.toOpenArray(0, wl - 1), m, adrs)
  adrs.setTypeAndClear(treeNode)
  adrs.setTreeIndex(idx)
  for k in 0 ..< h.p.hp:
    adrs.setTreeHeight(k + 1)
    let auth = @(sig.toOpenArray(wl + k * n, wl + k * n + n - 1))
    if ((idx shr k) and 1) == 0:
      adrs.setTreeIndex(adrs.getTreeIndex div 2)
      node = hashH(h, adrs, node, auth)
    else:
      adrs.setTreeIndex((adrs.getTreeIndex - 1) div 2)
      node = hashH(h, adrs, auth, node)
  node

func htSign(h: Hasher, m, skSeed: openArray[byte], idxTreeIn: uint64, idxLeafIn: int): seq[byte] =
  let p = h.p
  var adrs: Adrs
  var idxTree = idxTreeIn
  var idxLeaf = idxLeafIn
  adrs.setTree(idxTree)
  var part = xmssSign(h, m, skSeed, idxLeaf, adrs)
  result = part
  var root = xmssPkFromSig(h, idxLeaf, part, m, adrs)
  for j in 1 ..< p.d:
    idxLeaf = int(idxTree and ((1'u64 shl p.hp) - 1))
    idxTree = idxTree shr p.hp
    adrs.setLayer(j)
    adrs.setTree(idxTree)
    part = xmssSign(h, root, skSeed, idxLeaf, adrs)
    result.add part
    if j < p.d - 1:
      root = xmssPkFromSig(h, idxLeaf, part, root, adrs)

func htVerify(h: Hasher, m, sig, pkRoot: openArray[byte], idxTreeIn: uint64, idxLeafIn: int): bool =
  let p = h.p
  let part = (p.hp + p.wotsLen) * p.n
  var adrs: Adrs
  var idxTree = idxTreeIn
  var idxLeaf = idxLeafIn
  adrs.setTree(idxTree)
  var node = xmssPkFromSig(h, idxLeaf, sig.toOpenArray(0, part - 1), m, adrs)
  for j in 1 ..< p.d:
    idxLeaf = int(idxTree and ((1'u64 shl p.hp) - 1))
    idxTree = idxTree shr p.hp
    adrs.setLayer(j)
    adrs.setTree(idxTree)
    node = xmssPkFromSig(h, idxLeaf, sig.toOpenArray(j * part, (j + 1) * part - 1), node, adrs)
  var diff = 0'u8
  for i in 0 ..< p.n: diff = diff or (node[i] xor pkRoot[i])
  diff == 0

func forsSkGen(h: Hasher, skSeed: openArray[byte], adrs: Adrs, idx: int): seq[byte] =
  var skAdrs = adrs
  skAdrs.setTypeAndClear(forsPrf)
  skAdrs.setKeyPair(adrs.getKeyPair)
  skAdrs.setTreeHeight(0)
  skAdrs.setTreeIndex(idx)
  prf(h, skSeed, skAdrs)

func forsNode(h: Hasher, skSeed: openArray[byte], i, z: int, adrs: var Adrs): seq[byte] =
  if z == 0:
    var sk = forsSkGen(h, skSeed, adrs, i)
    adrs.setTreeHeight(0)
    adrs.setTreeIndex(i)
    result = hashF(h, adrs, sk)
    wipe(sk)
    return
  let l = forsNode(h, skSeed, 2 * i, z - 1, adrs)
  let r = forsNode(h, skSeed, 2 * i + 1, z - 1, adrs)
  adrs.setTreeHeight(z)
  adrs.setTreeIndex(i)
  hashH(h, adrs, l, r)

func forsSign(h: Hasher, md, skSeed: openArray[byte], adrs: var Adrs): seq[byte] =
  let p = h.p
  let indices = base2b(md, p.a, p.k)
  for i in 0 ..< p.k:
    result.add forsSkGen(h, skSeed, adrs, (i shl p.a) + indices[i])
    for j in 0 ..< p.a:
      let s = (indices[i] shr j) xor 1
      result.add forsNode(h, skSeed, (i shl (p.a - j)) + s, j, adrs)

func forsPkFromSig(h: Hasher, sig, md: openArray[byte], adrs: var Adrs): seq[byte] =
  let p = h.p
  let n = p.n
  let indices = base2b(md, p.a, p.k)
  let stride = (p.a + 1) * n
  var roots: seq[byte]
  for i in 0 ..< p.k:
    let base = i * stride
    adrs.setTreeHeight(0)
    adrs.setTreeIndex((i shl p.a) + indices[i])
    var node = hashF(h, adrs, sig.toOpenArray(base, base + n - 1))
    for j in 0 ..< p.a:
      adrs.setTreeHeight(j + 1)
      let auth = @(sig.toOpenArray(base + n + j * n, base + n + j * n + n - 1))
      if ((indices[i] shr j) and 1) == 0:
        adrs.setTreeIndex(adrs.getTreeIndex div 2)
        node = hashH(h, adrs, node, auth)
      else:
        adrs.setTreeIndex((adrs.getTreeIndex - 1) div 2)
        node = hashH(h, adrs, auth, node)
    roots.add node
  var rootsAdrs = adrs
  rootsAdrs.setTypeAndClear(forsRoots)
  rootsAdrs.setKeyPair(adrs.getKeyPair)
  hashT(h, rootsAdrs, roots)

func splitDigest(p: SlhParams, digest: openArray[byte]): tuple[md: seq[byte], tree: uint64, leaf: int] =
  let mdLen = (p.k * p.a + 7) div 8
  let treeBits = p.h - p.hp
  let treeLen = (treeBits + 7) div 8
  let leafLen = (p.hp + 7) div 8
  result.md = @(digest.toOpenArray(0, mdLen - 1))
  var t = 0'u64
  for i in 0 ..< treeLen: t = (t shl 8) or uint64(digest[mdLen + i])
  result.tree = if treeBits >= 64: t else: t and ((1'u64 shl treeBits) - 1)
  var l = 0
  for i in 0 ..< leafLen: l = (l shl 8) or int(digest[mdLen + treeLen + i])
  result.leaf = l and ((1 shl p.hp) - 1)

func keyGenInternal(p: SlhParams, skSeed, skPrf, pkSeed: openArray[byte]):
    tuple[publicKey, privateKey: seq[byte]] =
  let h = initHasher(p, pkSeed)
  var adrs: Adrs
  adrs.setLayer(p.d - 1)
  let root = xmssNode(h, skSeed, 0, p.hp, adrs)
  result.publicKey = @pkSeed & root
  result.privateKey = @skSeed & @skPrf & @pkSeed & root

func signInternal*(p: SlhParams, sk, mPrime, optRand: openArray[byte]): seq[byte] =
  ## SLH-DSA.Sign_internal (FIPS 205, algorithm 19) for an already-formatted M'.
  ## `optRand` is n bytes: fresh randomness for the hedged variant, or the
  ## public seed (bytes 2n..3n of the key) for the deterministic one.
  if sk.len != p.privateKeyBytes:
    raise newException(SlhDsaError, "private key has the wrong length")
  if optRand.len != p.n:
    raise newException(SlhDsaError, "optRand must be n bytes")
  let n = p.n
  var skSeed = @(sk.toOpenArray(0, n - 1))
  var skPrf = @(sk.toOpenArray(n, 2 * n - 1))
  defer:
    wipe(skSeed)
    wipe(skPrf)
  let pkSeed = @(sk.toOpenArray(2 * n, 3 * n - 1))
  let pkRoot = @(sk.toOpenArray(3 * n, 4 * n - 1))
  let h = initHasher(p, pkSeed)
  let r = prfMsg(p, skPrf, optRand, mPrime)
  let (md, idxTree, idxLeaf) = splitDigest(p, hashMsg(p, r, pkSeed, pkRoot, mPrime))
  var adrs: Adrs
  adrs.setTree(idxTree)
  adrs.setTypeAndClear(forsTree)
  adrs.setKeyPair(idxLeaf)
  let forsSig = forsSign(h, md, skSeed, adrs)
  let forsPk = forsPkFromSig(h, forsSig, md, adrs)
  result = r & forsSig & htSign(h, forsPk, skSeed, idxTree, idxLeaf)

func verifyInternal*(p: SlhParams, pk, mPrime, sig: openArray[byte]): bool =
  ## SLH-DSA.Verify_internal (FIPS 205, algorithm 20).
  if pk.len != p.publicKeyBytes or sig.len != p.signatureBytes: return false
  let n = p.n
  let pkSeed = @(pk.toOpenArray(0, n - 1))
  let pkRoot = @(pk.toOpenArray(n, 2 * n - 1))
  let h = initHasher(p, pkSeed)
  let r = @(sig.toOpenArray(0, n - 1))
  let forsLen = p.k * (1 + p.a) * n
  let forsSig = @(sig.toOpenArray(n, n + forsLen - 1))
  let htSig = @(sig.toOpenArray(n + forsLen, sig.high))
  let (md, idxTree, idxLeaf) = splitDigest(p, hashMsg(p, r, pkSeed, pkRoot, mPrime))
  var adrs: Adrs
  adrs.setTree(idxTree)
  adrs.setTypeAndClear(forsTree)
  adrs.setKeyPair(idxLeaf)
  let forsPk = forsPkFromSig(h, forsSig, md, adrs)
  htVerify(h, forsPk, htSig, pkRoot, idxTree, idxLeaf)

func keyGenDerand*(p: SlhParams, skSeed, skPrf, pkSeed: openArray[byte]):
    tuple[publicKey, privateKey: seq[byte]] =
  ## Key pair from three n-byte seeds. Use `keyGen` unless you need reproducible keys.
  if skSeed.len != p.n or skPrf.len != p.n or pkSeed.len != p.n:
    raise newException(SlhDsaError, "seeds must be n bytes")
  keyGenInternal(p, skSeed, skPrf, pkSeed)

proc keyGen*(p: SlhParams): tuple[publicKey, privateKey: seq[byte]] =
  var skSeed = randomBytes(p.n)
  var skPrf = randomBytes(p.n)
  var pkSeed = randomBytes(p.n)
  result = keyGenDerand(p, skSeed, skPrf, pkSeed)
  wipe(skSeed)
  wipe(skPrf)
  wipe(pkSeed)

func formatMessage(message, context: openArray[byte]): seq[byte] =
  if context.len > 255:
    raise newException(SlhDsaError, "context is longer than 255 bytes")
  result = @[0'u8, byte context.len]
  result.add context
  result.add message

func signDerand*(p: SlhParams, privateKey, message: openArray[byte],
                 context: openArray[byte] = [], optRand: openArray[byte] = []): seq[byte] =
  ## Signature with caller-supplied randomness (n bytes). Empty `optRand` gives
  ## the deterministic variant, which uses the public seed.
  if privateKey.len != p.privateKeyBytes:
    raise newException(SlhDsaError, "private key has the wrong length")
  let rnd = if optRand.len == 0: @(privateKey.toOpenArray(2 * p.n, 3 * p.n - 1)) else: @optRand
  signInternal(p, privateKey, formatMessage(message, context), rnd)

proc sign*(p: SlhParams, privateKey, message: openArray[byte],
           context: openArray[byte] = []): seq[byte] =
  ## Hedged signature (fresh randomness).
  signDerand(p, privateKey, message, context, randomBytes(p.n))

func verify*(p: SlhParams, publicKey, message, signature: openArray[byte],
             context: openArray[byte] = []): bool =
  ## False for any invalid input, including wrong lengths.
  if context.len > 255: return false
  verifyInternal(p, publicKey, formatMessage(message, context), signature)

func preHashedChecked(message: openArray[byte], hash: PreHash, context: openArray[byte]): seq[byte] =
  if context.len > 255:
    raise newException(SlhDsaError, "context is longer than 255 bytes")
  preHashed(message, hash, context)

func signPreHashDerand*(p: SlhParams, privateKey, message: openArray[byte], hash: PreHash,
                        context: openArray[byte] = [], optRand: openArray[byte] = []): seq[byte] =
  ## HashSLH-DSA: signs the digest of `message` (FIPS 205, algorithm 23).
  if privateKey.len != p.privateKeyBytes:
    raise newException(SlhDsaError, "private key has the wrong length")
  let rnd = if optRand.len == 0: @(privateKey.toOpenArray(2 * p.n, 3 * p.n - 1)) else: @optRand
  signInternal(p, privateKey, preHashedChecked(message, hash, context), rnd)

proc signPreHash*(p: SlhParams, privateKey, message: openArray[byte], hash: PreHash,
                  context: openArray[byte] = []): seq[byte] =
  signPreHashDerand(p, privateKey, message, hash, context, randomBytes(p.n))

func verifyPreHash*(p: SlhParams, publicKey, message, signature: openArray[byte],
                    hash: PreHash, context: openArray[byte] = []): bool =
  if context.len > 255: return false
  verifyInternal(p, publicKey, preHashed(message, hash, context), signature)
