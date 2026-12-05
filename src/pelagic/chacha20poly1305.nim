## ChaCha20, Poly1305 and the ChaCha20-Poly1305 AEAD of RFC 8439, plus the
## XChaCha20-Poly1305 variant with a 24-byte nonce (draft-irtf-cfrg-xchacha).
##
## Everything is add, rotate and xor on 32-bit words, and the Poly1305 limbs
## are 26 bits wide so products fit in 64 bits;
## there are no table lookups or branches on key or message bytes. The
## authentication tag is compared in constant time before any plaintext is
## returned.

import ./[wipe, simd]

type
  AeadError* = object of CatchableError

const
  KeyBytes* = 32
  NonceBytes* = 12
  XNonceBytes* = 24
  TagBytes* = 16

template rotl(x: uint32, n: static int): uint32 = (x shl n) or (x shr (32 - n))

func le32(b: openArray[byte], i: int): uint32 =
  uint32(b[i]) or (uint32(b[i + 1]) shl 8) or (uint32(b[i + 2]) shl 16) or (uint32(b[i + 3]) shl 24)

func putLe32(b: var openArray[byte], i: int, v: uint32) =
  for k in 0 ..< 4: b[i + k] = byte(v shr (8 * k))

template quarter(s: var array[16, uint32], a, b, c, d: int) =
  s[a] += s[b]; s[d] = rotl(s[d] xor s[a], 16)
  s[c] += s[d]; s[b] = rotl(s[b] xor s[c], 12)
  s[a] += s[b]; s[d] = rotl(s[d] xor s[a], 8)
  s[c] += s[d]; s[b] = rotl(s[b] xor s[c], 7)

func rounds(s: var array[16, uint32]) =
  for _ in 0 ..< 10:
    quarter(s, 0, 4, 8, 12)
    quarter(s, 1, 5, 9, 13)
    quarter(s, 2, 6, 10, 14)
    quarter(s, 3, 7, 11, 15)
    quarter(s, 0, 5, 10, 15)
    quarter(s, 1, 6, 11, 12)
    quarter(s, 2, 7, 8, 13)
    quarter(s, 3, 4, 9, 14)

func initState(key: openArray[byte], counter: uint32, nonce: openArray[byte]): array[16, uint32] =
  result[0] = 0x61707865'u32
  result[1] = 0x3320646e'u32
  result[2] = 0x79622d32'u32
  result[3] = 0x6b206574'u32
  for i in 0 ..< 8: result[4 + i] = le32(key, 4 * i)
  result[12] = counter
  for i in 0 ..< 3: result[13 + i] = le32(nonce, 4 * i)

func block64(key: openArray[byte], counter: uint32, nonce: openArray[byte]): array[64, byte] =
  var init = initState(key, counter, nonce)
  var s = init
  rounds(s)
  for i in 0 ..< 16: putLe32(result, 4 * i, s[i] + init[i])
  wipe(init)
  wipe(s)

func keystream4(init: array[16, uint32], counter: uint32, ks: var array[256, byte]) =
  ## Four consecutive blocks at once, one per lane, so the compiler can use
  ## vector registers for the rounds.
  var x: array[16, array[4, uint32]]
  for i in 0 ..< 16:
    for l in 0 ..< 4: x[i][l] = init[i]
  for l in 0 ..< 4: x[12][l] = counter + uint32(l)
  let start = x
  template quarter4(a, b, c, d: int) =
    for l in 0 ..< 4:
      x[a][l] += x[b][l]; x[d][l] = rotl(x[d][l] xor x[a][l], 16)
    for l in 0 ..< 4:
      x[c][l] += x[d][l]; x[b][l] = rotl(x[b][l] xor x[c][l], 12)
    for l in 0 ..< 4:
      x[a][l] += x[b][l]; x[d][l] = rotl(x[d][l] xor x[a][l], 8)
    for l in 0 ..< 4:
      x[c][l] += x[d][l]; x[b][l] = rotl(x[b][l] xor x[c][l], 7)
  for _ in 0 ..< 10:
    quarter4(0, 4, 8, 12)
    quarter4(1, 5, 9, 13)
    quarter4(2, 6, 10, 14)
    quarter4(3, 7, 11, 15)
    quarter4(0, 5, 10, 15)
    quarter4(1, 6, 11, 12)
    quarter4(2, 7, 8, 13)
    quarter4(3, 4, 9, 14)
  for l in 0 ..< 4:
    for i in 0 ..< 16:
      putLe32(ks, 64 * l + 4 * i, x[i][l] + start[i][l])

func chacha20Xor*(key, nonce, data: openArray[byte], counter: uint32 = 0): seq[byte] =
  ## Encrypts or decrypts `data` (the operation is its own inverse). A 32-byte
  ## key and 12-byte nonce are required. Never reuse a (key, nonce) pair.
  if key.len != KeyBytes or nonce.len != NonceBytes:
    raise newException(AeadError, "ChaCha20 needs a 32-byte key and a 12-byte nonce")
  result = newSeq[byte](data.len)
  var init = initState(key, counter, nonce)
  var ctr = counter
  var pos = 0
  var ks4: array[256, byte]
  when simdBuild:
    if data.len >= 512 and hasFeatures(FeatAvx2):
      init[12] = ctr
      let n = int(chachaAvx2Raw(addr init[0], unsafeAddr data[0], addr result[0], csize_t(data.len)))
      pos += n
      ctr += uint32(n div 64)
  while data.len - pos >= 256:
    keystream4(init, ctr, ks4)
    for i in 0 ..< 256: result[pos + i] = data[pos + i] xor ks4[i]
    pos += 256
    ctr += 4
  wipe(ks4)
  while pos < data.len:
    var ks = block64(key, ctr, nonce)
    let n = min(64, data.len - pos)
    for i in 0 ..< n: result[pos + i] = data[pos + i] xor ks[i]
    wipe(ks)
    pos += n
    inc ctr
  wipe(init)

func hChaCha20(key, nonce16: openArray[byte]): array[32, byte] =
  var s: array[16, uint32]
  s[0] = 0x61707865'u32
  s[1] = 0x3320646e'u32
  s[2] = 0x79622d32'u32
  s[3] = 0x6b206574'u32
  for i in 0 ..< 8: s[4 + i] = le32(key, 4 * i)
  for i in 0 ..< 4: s[12 + i] = le32(nonce16, 4 * i)
  rounds(s)
  for i in 0 ..< 4:
    putLe32(result, 4 * i, s[i])
    putLe32(result, 16 + 4 * i, s[12 + i])
  wipe(s)

type Poly1305 = object
  r0, r1, r2, r3, r4, s1, s2, s3, s4: uint64
  h0, h1, h2, h3, h4: uint64
  pad: array[16, byte]
  buf: array[16, byte]
  bufLen: int
  hw: bool                    ## 64-bit limbs in native/x86.c instead of h0..h4
  st: array[25, uint64]

func initPoly1305(key: openArray[byte]): Poly1305 =
  when simdBuild:
    if hasFeatures(0):
      result.hw = true
      polyInitRaw(addr result.st[0], unsafeAddr key[0])
      return
  result.r0 = uint64(le32(key, 0)) and 0x3ffffff
  result.r1 = (uint64(le32(key, 3)) shr 2) and 0x3ffff03
  result.r2 = (uint64(le32(key, 6)) shr 4) and 0x3ffc0ff
  result.r3 = (uint64(le32(key, 9)) shr 6) and 0x3f03fff
  result.r4 = (uint64(le32(key, 12)) shr 8) and 0x00fffff
  result.s1 = result.r1 * 5
  result.s2 = result.r2 * 5
  result.s3 = result.r3 * 5
  result.s4 = result.r4 * 5
  for i in 0 ..< 16: result.pad[i] = key[16 + i]

func blocks(p: var Poly1305, m: openArray[byte], start, count: int, hibit: uint64) =
  ## Absorbs `count` whole 16-byte blocks of `m` beginning at `start`.
  when simdBuild:
    if p.hw:
      polyBlocksRaw(addr p.st[0], unsafeAddr m[start], csize_t(count), culonglong(hibit shr 24))
      return
  const mask = 0x3ffffff'u64
  var h0 = p.h0
  var h1 = p.h1
  var h2 = p.h2
  var h3 = p.h3
  var h4 = p.h4
  let r0 = p.r0
  let r1 = p.r1
  let r2 = p.r2
  let r3 = p.r3
  let r4 = p.r4
  let s1 = p.s1
  let s2 = p.s2
  let s3 = p.s3
  let s4 = p.s4
  var pos = start
  for _ in 0 ..< count:
    h0 += uint64(le32(m, pos)) and mask
    h1 += (uint64(le32(m, pos + 3)) shr 2) and mask
    h2 += (uint64(le32(m, pos + 6)) shr 4) and mask
    h3 += (uint64(le32(m, pos + 9)) shr 6) and mask
    h4 += (uint64(le32(m, pos + 12)) shr 8) or hibit
    pos += 16
    let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1
    var d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2
    var d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3
    var d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4
    var d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0
    var c = d0 shr 26
    h0 = d0 and mask
    d1 += c; c = d1 shr 26; h1 = d1 and mask
    d2 += c; c = d2 shr 26; h2 = d2 and mask
    d3 += c; c = d3 shr 26; h3 = d3 and mask
    d4 += c; c = d4 shr 26; h4 = d4 and mask
    h0 += c * 5
    c = h0 shr 26; h0 = h0 and mask
    h1 += c
  p.h0 = h0
  p.h1 = h1
  p.h2 = h2
  p.h3 = h3
  p.h4 = h4

func update(p: var Poly1305, data: openArray[byte]) =
  var pos = 0
  if p.bufLen > 0:
    while pos < data.len and p.bufLen < 16:
      p.buf[p.bufLen] = data[pos]
      inc p.bufLen
      inc pos
    if p.bufLen == 16:
      let b = p.buf
      p.blocks(b, 0, 1, 1'u64 shl 24)
      p.bufLen = 0
  let whole = (data.len - pos) div 16
  if whole > 0:
    p.blocks(data, pos, whole, 1'u64 shl 24)
    pos += 16 * whole
  while pos < data.len:
    p.buf[p.bufLen] = data[pos]
    inc p.bufLen
    inc pos

func padTo16(p: var Poly1305) =
  ## Zero padding up to a block boundary, as the AEAD construction requires.
  if p.bufLen > 0:
    for i in p.bufLen ..< 16: p.buf[i] = 0
    let b = p.buf
    p.blocks(b, 0, 1, 1'u64 shl 24)
    p.bufLen = 0

func finish(p: var Poly1305): array[16, byte] =
  const mask = 0x3ffffff'u64
  if p.bufLen > 0:
    var blk: array[16, byte]
    for i in 0 ..< p.bufLen: blk[i] = p.buf[i]
    blk[p.bufLen] = 1
    p.blocks(blk, 0, 1, 0)
    p.bufLen = 0
  when simdBuild:
    if p.hw:
      polyFinishRaw(addr p.st[0], addr result[0])
      wipe(p)
      return
  var h0 = p.h0
  var h1 = p.h1
  var h2 = p.h2
  var h3 = p.h3
  var h4 = p.h4
  var c = h1 shr 26; h1 = h1 and mask
  h2 += c; c = h2 shr 26; h2 = h2 and mask
  h3 += c; c = h3 shr 26; h3 = h3 and mask
  h4 += c; c = h4 shr 26; h4 = h4 and mask
  h0 += c * 5; c = h0 shr 26; h0 = h0 and mask
  h1 += c

  # h - (2^130 - 5); keep it when the subtraction does not borrow.
  var g0 = h0 + 5
  c = g0 shr 26; g0 = g0 and mask
  var g1 = h1 + c
  c = g1 shr 26; g1 = g1 and mask
  var g2 = h2 + c
  c = g2 shr 26; g2 = g2 and mask
  var g3 = h3 + c
  c = g3 shr 26; g3 = g3 and mask
  let g4 = h4 + c - (1'u64 shl 26)
  let keep = (g4 shr 63) - 1
  let drop = not keep
  h0 = (h0 and drop) or (g0 and keep)
  h1 = (h1 and drop) or (g1 and keep)
  h2 = (h2 and drop) or (g2 and keep)
  h3 = (h3 and drop) or (g3 and keep)
  h4 = (h4 and drop) or ((g4 and mask) and keep)

  let w0 = (h0 or (h1 shl 26)) and 0xffffffff'u64
  let w1 = ((h1 shr 6) or (h2 shl 20)) and 0xffffffff'u64
  let w2 = ((h2 shr 12) or (h3 shl 14)) and 0xffffffff'u64
  let w3 = ((h3 shr 18) or (h4 shl 8)) and 0xffffffff'u64
  var f = w0 + uint64(le32(p.pad, 0))
  putLe32(result, 0, uint32(f))
  f = w1 + uint64(le32(p.pad, 4)) + (f shr 32)
  putLe32(result, 4, uint32(f))
  f = w2 + uint64(le32(p.pad, 8)) + (f shr 32)
  putLe32(result, 8, uint32(f))
  f = w3 + uint64(le32(p.pad, 12)) + (f shr 32)
  putLe32(result, 12, uint32(f))
  wipe(p)

func poly1305*(key, msg: openArray[byte]): array[16, byte] =
  ## One-time authenticator. `key` is 32 bytes and must be used for a single
  ## message only.
  if key.len != 32:
    raise newException(AeadError, "Poly1305 needs a 32-byte key")
  var p = initPoly1305(key)
  p.update(msg)
  p.finish()

func tagFor(key, nonce, aad, ciphertext: openArray[byte]): array[16, byte] =
  var otk = block64(key, 0, nonce)
  var p = initPoly1305(otk.toOpenArray(0, 31))
  wipe(otk)
  p.update(aad)
  p.padTo16()
  p.update(ciphertext)
  p.padTo16()
  var lens: array[16, byte]
  for i in 0 ..< 8:
    lens[i] = byte(uint64(aad.len) shr (8 * i))
    lens[8 + i] = byte(uint64(ciphertext.len) shr (8 * i))
  p.update(lens)
  p.finish()

func seal*(key, nonce, plaintext: openArray[byte], aad: openArray[byte] = []): seq[byte] =
  ## ChaCha20-Poly1305 (RFC 8439). Returns the ciphertext followed by the
  ## 16-byte tag. Never reuse a (key, nonce) pair; with random nonces use
  ## `xseal` instead.
  result = chacha20Xor(key, nonce, plaintext, 1)
  result.add tagFor(key, nonce, aad, result)

func open*(key, nonce, sealed: openArray[byte], aad: openArray[byte] = []): seq[byte] =
  ## Returns the plaintext, or raises `AeadError` if the tag does not match.
  ## No plaintext is produced for a message that fails authentication.
  if key.len != KeyBytes or nonce.len != NonceBytes:
    raise newException(AeadError, "ChaCha20-Poly1305 needs a 32-byte key and a 12-byte nonce")
  if sealed.len < TagBytes:
    raise newException(AeadError, "message is shorter than the tag")
  let ctLen = sealed.len - TagBytes
  let ct = @(sealed.toOpenArray(0, ctLen - 1))
  let want = tagFor(key, nonce, aad, ct)
  var diff = 0'u8
  for i in 0 ..< TagBytes: diff = diff or (want[i] xor sealed[ctLen + i])
  if diff != 0:
    raise newException(AeadError, "authentication failed")
  chacha20Xor(key, nonce, ct, 1)

func xseal*(key, nonce, plaintext: openArray[byte], aad: openArray[byte] = []): seq[byte] =
  ## XChaCha20-Poly1305: a 24-byte nonce, large enough to pick at random.
  if key.len != KeyBytes or nonce.len != XNonceBytes:
    raise newException(AeadError, "XChaCha20-Poly1305 needs a 32-byte key and a 24-byte nonce")
  var subkey = hChaCha20(key, nonce.toOpenArray(0, 15))
  var inner: array[12, byte]
  for i in 0 ..< 8: inner[4 + i] = nonce[16 + i]
  result = seal(subkey, inner, plaintext, aad)
  wipe(subkey)

func xopen*(key, nonce, sealed: openArray[byte], aad: openArray[byte] = []): seq[byte] =
  if key.len != KeyBytes or nonce.len != XNonceBytes:
    raise newException(AeadError, "XChaCha20-Poly1305 needs a 32-byte key and a 24-byte nonce")
  var subkey = hChaCha20(key, nonce.toOpenArray(0, 15))
  var inner: array[12, byte]
  for i in 0 ..< 8: inner[4 + i] = nonce[16 + i]
  result = open(subkey, inner, sealed, aad)
  wipe(subkey)
