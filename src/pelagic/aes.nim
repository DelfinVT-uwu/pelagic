## AES-128, AES-192 and AES-256 (FIPS 197) and AES-GCM (NIST SP 800-38D).
##
## There are no lookup tables. A table indexed by secret bytes leaks through
## cache timing. The rounds run bitsliced: four blocks (64 bytes) are held as
## eight 64-bit planes, so SubBytes is a logic circuit and ShiftRows
## and MixColumns are shifts and masks. Nothing depends on a secret through an index or a
## branch. The byte-wise `sbox`, `shiftRows` and `mixColumns` below are the
## scalar reference that the tests compare the planes against; `sbox` also
## serves the key schedule. GHASH multiplies in GF(2^128) with masks.

import ./wipe

from ./chacha20poly1305 import AeadError
import ./simd

export AeadError

type
  Planes = array[8, uint64]
  AesKey* = object
    round: seq[array[16, byte]]
    planes: seq[Planes]      # each round key replicated for four blocks

func xtime(a: uint8): uint8 {.inline.} =
  (a shl 1) xor (0x1b'u8 and (0'u8 - (a shr 7)))

func gmul(a, b: uint8): uint8 =
  var x = a
  var y = b
  for _ in 0 ..< 8:
    result = result xor (x and (0'u8 - (y and 1)))
    x = xtime(x)
    y = y shr 1

func inverse(x: uint8): uint8 =
  ## x^254, which is 0 for 0, as the product of x^2, x^4, ..., x^128.
  var sq = x
  result = 1
  for _ in 0 ..< 7:
    sq = gmul(sq, sq)
    result = gmul(result, sq)

func rotl8(x: uint8, n: int): uint8 {.inline.} = (x shl n) or (x shr (8 - n))

func sbox(x: uint8): uint8 =
  let b = inverse(x)
  b xor rotl8(b, 1) xor rotl8(b, 2) xor rotl8(b, 3) xor rotl8(b, 4) xor 0x63'u8

func invSbox(x: uint8): uint8 =
  let t = rotl8(x, 1) xor rotl8(x, 3) xor rotl8(x, 6) xor 0x05'u8
  inverse(t)

func transpose8(x: uint64): uint64 {.inline.} =
  ## Transposes an 8x8 bit matrix held in a uint64 (it is its own inverse).
  result = x
  var t = (result xor (result shr 7)) and 0x00AA00AA00AA00AA'u64
  result = result xor t xor (t shl 7)
  t = (result xor (result shr 14)) and 0x0000CCCC0000CCCC'u64
  result = result xor t xor (t shl 14)
  t = (result xor (result shr 28)) and 0x00000000F0F0F0F0'u64
  result = result xor t xor (t shl 28)

func toPlanes(s: array[64, byte]): Planes =
  ## Plane c holds bit c of every byte; lane k is byte k.
  for j in 0 ..< 8:
    var x = 0'u64
    for r in 0 ..< 8: x = x or (uint64(s[8 * j + r]) shl (8 * r))
    let t = transpose8(x)
    for c in 0 ..< 8: result[c] = result[c] or (((t shr (8 * c)) and 0xff) shl (8 * j))

func fromPlanes(p: Planes): array[64, byte] =
  for j in 0 ..< 8:
    var t = 0'u64
    for c in 0 ..< 8: t = t or (((p[c] shr (8 * j)) and 0xff) shl (8 * c))
    let x = transpose8(t)
    for r in 0 ..< 8: result[8 * j + r] = byte((x shr (8 * r)) and 0xff)

func planeSbox(q: Planes): Planes =
  ## The AES S-box on 64 byte lanes at once, as a 113-gate logic circuit.
  ## x0 is the high bit, x7 the low bit.
  let x0 = q[7]; let x1 = q[6]; let x2 = q[5]; let x3 = q[4]
  let x4 = q[3]; let x5 = q[2]; let x6 = q[1]; let x7 = q[0]

  let y14 = x3 xor x5
  let y13 = x0 xor x6
  let y9 = x0 xor x3
  let y8 = x0 xor x5
  let t0 = x1 xor x2
  let y1 = t0 xor x7
  let y4 = y1 xor x3
  let y12 = y13 xor y14
  let y2 = y1 xor x0
  let y5 = y1 xor x6
  let y3 = y5 xor y8
  let t1 = x4 xor y12
  let y15 = t1 xor x5
  let y20 = t1 xor x1
  let y6 = y15 xor x7
  let y10 = y15 xor t0
  let y11 = y20 xor y9
  let y7 = x7 xor y11
  let y17 = y10 xor y11
  let y19 = y10 xor y8
  let y16 = t0 xor y11
  let y21 = y13 xor y16
  let y18 = x0 xor y16

  let t2 = y12 and y15
  let t3 = y3 and y6
  let t4 = t3 xor t2
  let t5 = y4 and x7
  let t6 = t5 xor t2
  let t7 = y13 and y16
  let t8 = y5 and y1
  let t9 = t8 xor t7
  let t10 = y2 and y7
  let t11 = t10 xor t7
  let t12 = y9 and y11
  let t13 = y14 and y17
  let t14 = t13 xor t12
  let t15 = y8 and y10
  let t16 = t15 xor t12
  let t17 = t4 xor t14
  let t18 = t6 xor t16
  let t19 = t9 xor t14
  let t20 = t11 xor t16
  let t21 = t17 xor y20
  let t22 = t18 xor y19
  let t23 = t19 xor y21
  let t24 = t20 xor y18

  let t25 = t21 xor t22
  let t26 = t21 and t23
  let t27 = t24 xor t26
  let t28 = t25 and t27
  let t29 = t28 xor t22
  let t30 = t23 xor t24
  let t31 = t22 xor t26
  let t32 = t31 and t30
  let t33 = t32 xor t24
  let t34 = t23 xor t33
  let t35 = t27 xor t33
  let t36 = t24 and t35
  let t37 = t36 xor t34
  let t38 = t27 xor t36
  let t39 = t29 and t38
  let t40 = t25 xor t39

  let t41 = t40 xor t37
  let t42 = t29 xor t33
  let t43 = t29 xor t40
  let t44 = t33 xor t37
  let t45 = t42 xor t41
  let z0 = t44 and y15
  let z1 = t37 and y6
  let z2 = t33 and x7
  let z3 = t43 and y16
  let z4 = t40 and y1
  let z5 = t29 and y7
  let z6 = t42 and y11
  let z7 = t45 and y17
  let z8 = t41 and y10
  let z9 = t44 and y12
  let z10 = t37 and y3
  let z11 = t33 and y4
  let z12 = t43 and y13
  let z13 = t40 and y5
  let z14 = t29 and y2
  let z15 = t42 and y9
  let z16 = t45 and y14
  let z17 = t41 and y8

  let t46 = z15 xor z16
  let t47 = z10 xor z11
  let t48 = z5 xor z13
  let t49 = z9 xor z10
  let t50 = z2 xor z12
  let t51 = z2 xor z5
  let t52 = z7 xor z8
  let t53 = z0 xor z3
  let t54 = z6 xor z7
  let t55 = z16 xor z17
  let t56 = z12 xor t48
  let t57 = t50 xor t53
  let t58 = z4 xor t46
  let t59 = z3 xor t54
  let t60 = t46 xor t57
  let t61 = z14 xor t57
  let t62 = t52 xor t58
  let t63 = t49 xor t58
  let t64 = z4 xor t59
  let t65 = t61 xor t62
  let t66 = z1 xor t63
  let s0 = t59 xor t63
  let s6 = t56 xor not t62
  let s7 = t48 xor not t60
  let t67 = t64 xor t65
  let s3 = t53 xor t66
  let s4 = t51 xor t66
  let s5 = t47 xor t65
  let s1 = t64 xor not s3
  let s2 = t55 xor not t67

  result = [s7, s6, s5, s4, s3, s2, s1, s0]

func planeInvAffine(p: Planes): Planes =
  ## Linear part of the inverse affine map: bit i is b[i-1] ^ b[i-3] ^ b[i-6].
  for i in 0 ..< 8:
    result[i] = p[(i + 7) mod 8] xor p[(i + 5) mod 8] xor p[(i + 2) mod 8]

func planeSubBytes(q: Planes, inverse: bool): Planes =
  if inverse:
    # InvS(x) = Ainv(S(t)) ^ 0x05 with t = Ainv(x) ^ 0x05, since S(x) = A(x^-1) ^ 0x63
    var t = planeInvAffine(q)
    t[0] = not t[0]
    t[2] = not t[2]
    result = planeInvAffine(planeSbox(t))
    result[0] = not result[0]
    result[2] = not result[2]
  else:
    result = planeSbox(q)

func subLayer(s: var array[64, byte], inverse: bool) =
  s = fromPlanes(planeSubBytes(toPlanes(s), inverse))

func rowMask(r: int): uint64 =
  for g in 0 ..< 4:
    for c in 0 ..< 4: result = result or (1'u64 shl (16 * g + r + 4 * c))

func rowColsMask(r, fromCol, toCol: int): uint64 =
  ## Lanes of row r whose column is in fromCol ..< toCol, in all four blocks.
  for g in 0 ..< 4:
    for c in fromCol ..< toCol: result = result or (1'u64 shl (16 * g + r + 4 * c))

func planeShiftRows(x: uint64, inverse: bool): uint64 =
  ## Lane 16*block + row + 4*column. Row r moves left by r columns (right when
  ## inverting) inside each block.
  result = x and rowMask(0)
  for r in 1 ..< 4:
    if not inverse:
      result = result or ((x shr (4 * r)) and rowColsMask(r, 0, 4 - r)) or
               ((x shl (16 - 4 * r)) and rowColsMask(r, 4 - r, 4))
    else:
      result = result or ((x shl (4 * r)) and rowColsMask(r, r, 4)) or
               ((x shr (16 - 4 * r)) and rowColsMask(r, 0, r))

func rotRows(x: uint64, n: int): uint64 =
  ## Lane (row r, column c) takes the lane of row (r+n) mod 4, same column.
  case n
  of 1: ((x shr 1) and 0x7777777777777777'u64) or ((x shl 3) and 0x8888888888888888'u64)
  of 2: ((x shr 2) and 0x3333333333333333'u64) or ((x shl 2) and 0xcccccccccccccccc'u64)
  else: ((x shr 3) and 0x1111111111111111'u64) or ((x shl 1) and 0xeeeeeeeeeeeeeeee'u64)

func planeXtime(u: Planes): Planes =
  [u[7], u[0] xor u[7], u[1], u[2] xor u[7], u[3] xor u[7], u[4], u[5], u[6]]

func planeMixColumns(a: Planes, inverse: bool): Planes =
  ## b_r = 2(a_r ^ a_{r+1}) ^ a_{r+1} ^ a_{r+2} ^ a_{r+3}. The inverse first
  ## applies a' = a ^ 4(a ^ rot2(a)), because InvMixColumns = MixColumns o that.
  var a1 = a
  if inverse:
    var v: Planes
    for i in 0 ..< 8: v[i] = a[i] xor rotRows(a[i], 2)
    let v4 = planeXtime(planeXtime(v))
    for i in 0 ..< 8: a1[i] = a[i] xor v4[i]
  var u: Planes
  for i in 0 ..< 8: u[i] = a1[i] xor rotRows(a1[i], 1)
  let m = planeXtime(u)
  for i in 0 ..< 8:
    result[i] = m[i] xor rotRows(a1[i], 1) xor rotRows(a1[i], 2) xor rotRows(a1[i], 3)

func expandKey*(key: openArray[byte]): AesKey =
  ## Accepts 16, 24 or 32 bytes; raises `AeadError` otherwise.
  let nk = key.len div 4
  if key.len notin [16, 24, 32]:
    raise newException(AeadError, "AES key must be 16, 24 or 32 bytes")
  let rounds = nk + 6
  var w = newSeq[array[4, byte]](4 * (rounds + 1))
  for i in 0 ..< nk:
    for j in 0 ..< 4: w[i][j] = key[4 * i + j]
  var rcon = 1'u8
  for i in nk ..< w.len:
    var t = w[i - 1]
    if i mod nk == 0:
      # Built in a temporary: assigning the array to `t` directly can write
      # t[0] before the last element reads it.
      let rotated = [sbox(t[1]) xor rcon, sbox(t[2]), sbox(t[3]), sbox(t[0])]
      t = rotated
      rcon = xtime(rcon)
    elif nk > 6 and i mod nk == 4:
      for j in 0 ..< 4: t[j] = sbox(t[j])
    for j in 0 ..< 4: w[i][j] = w[i - nk][j] xor t[j]
  result.round = newSeq[array[16, byte]](rounds + 1)
  for r in 0 .. rounds:
    for c in 0 ..< 4:
      for j in 0 ..< 4: result.round[r][4 * c + j] = w[4 * r + c][j]
  result.planes = newSeq[Planes](rounds + 1)
  for r in 0 .. rounds:
    var four: array[64, byte]
    for q in 0 ..< 4:
      for i in 0 ..< 16: four[16 * q + i] = result.round[r][i]
    result.planes[r] = toPlanes(four)
    wipe(four)
  wipe(w)

func wipe*(k: var AesKey) =
  ## Clears the round keys; call it when the key is no longer needed.
  wipe(k.round)
  wipe(k.planes)

func addRoundKey(s: var array[16, byte], k: array[16, byte]) =
  for i in 0 ..< 16: s[i] = s[i] xor k[i]

func shiftRows(s: var array[16, byte], inverse: bool) =
  let o = s
  for r in 1 ..< 4:
    for c in 0 ..< 4:
      let src = if inverse: (c + 4 - r) mod 4 else: (c + r) mod 4
      s[r + 4 * c] = o[r + 4 * src]

func mixColumns(s: var array[16, byte], inverse: bool) =
  for c in 0 ..< 4:
    let a0 = s[4 * c]
    let a1 = s[4 * c + 1]
    let a2 = s[4 * c + 2]
    let a3 = s[4 * c + 3]
    if inverse:
      s[4 * c] = gmul(a0, 14) xor gmul(a1, 11) xor gmul(a2, 13) xor gmul(a3, 9)
      s[4 * c + 1] = gmul(a0, 9) xor gmul(a1, 14) xor gmul(a2, 11) xor gmul(a3, 13)
      s[4 * c + 2] = gmul(a0, 13) xor gmul(a1, 9) xor gmul(a2, 14) xor gmul(a3, 11)
      s[4 * c + 3] = gmul(a0, 11) xor gmul(a1, 13) xor gmul(a2, 9) xor gmul(a3, 14)
    else:
      s[4 * c] = xtime(a0) xor (xtime(a1) xor a1) xor a2 xor a3
      s[4 * c + 1] = a0 xor xtime(a1) xor (xtime(a2) xor a2) xor a3
      s[4 * c + 2] = a0 xor a1 xor xtime(a2) xor (xtime(a3) xor a3)
      s[4 * c + 3] = (xtime(a0) xor a0) xor a1 xor a2 xor xtime(a3)

func addKey(q: var Planes, k: Planes) {.inline.} =
  for i in 0 ..< 8: q[i] = q[i] xor k[i]

func encryptBlocks(k: AesKey, s: var array[64, byte]) =
  ## Four blocks in place, kept as bit planes for all rounds.
  let last = k.planes.len - 1
  var q = toPlanes(s)
  addKey(q, k.planes[0])
  for r in 1 ..< last:
    q = planeSubBytes(q, false)
    for i in 0 ..< 8: q[i] = planeShiftRows(q[i], false)
    q = planeMixColumns(q, false)
    addKey(q, k.planes[r])
  q = planeSubBytes(q, false)
  for i in 0 ..< 8: q[i] = planeShiftRows(q[i], false)
  addKey(q, k.planes[last])
  s = fromPlanes(q)

func decryptBlocks(k: AesKey, s: var array[64, byte]) =
  let last = k.planes.len - 1
  var q = toPlanes(s)
  addKey(q, k.planes[last])
  for r in countdown(last - 1, 1):
    for i in 0 ..< 8: q[i] = planeShiftRows(q[i], true)
    q = planeSubBytes(q, true)
    addKey(q, k.planes[r])
    q = planeMixColumns(q, true)
  for i in 0 ..< 8: q[i] = planeShiftRows(q[i], true)
  q = planeSubBytes(q, true)
  addKey(q, k.planes[0])
  s = fromPlanes(q)

template useAesNi(): bool =
  hasFeatures(FeatAes or FeatSsse3 or FeatSse41)

template usePclmul(): bool =
  hasFeatures(FeatPclmul or FeatSsse3)

func encryptBlock*(k: AesKey, block16: openArray[byte]): array[16, byte] =
  if block16.len != 16: raise newException(AeadError, "AES block must be 16 bytes")
  when simdBuild:
    if useAesNi():
      aesBlockRaw(unsafeAddr k.round[0], cint(k.round.len - 1), unsafeAddr block16[0], addr result[0])
      return
  var s: array[64, byte]
  for i in 0 ..< 16: s[i] = block16[i]
  encryptBlocks(k, s)
  for i in 0 ..< 16: result[i] = s[i]

func ecbEncrypt*(k: AesKey, data: openArray[byte]): seq[byte] =
  ## Encrypts every 16-byte block independently, four at a time. ECB hides
  ## nothing about repeated blocks: this exists for constructions that need a
  ## raw block cipher over public inputs, such as FrodoKEM's matrix expansion.
  if data.len mod 16 != 0: raise newException(AeadError, "ECB input must be a multiple of 16 bytes")
  result = newSeq[byte](data.len)
  var i = 0
  while i < data.len:
    var s: array[64, byte]
    let n = min(64, data.len - i)
    for j in 0 ..< n: s[j] = data[i + j]
    encryptBlocks(k, s)
    for j in 0 ..< n: result[i + j] = s[j]
    i += 64

func decryptBlock*(k: AesKey, block16: openArray[byte]): array[16, byte] =
  if block16.len != 16: raise newException(AeadError, "AES block must be 16 bytes")
  var s: array[64, byte]
  for i in 0 ..< 16: s[i] = block16[i]
  decryptBlocks(k, s)
  for i in 0 ..< 16: result[i] = s[i]

type Gf128 = tuple[hi, lo: uint64]

func be64(b: openArray[byte], i: int): uint64 =
  for j in 0 ..< 8: result = (result shl 8) or uint64(b[i + j])

func rev64(x: uint64): uint64 =
  var v = x
  v = ((v and 0x5555555555555555'u64) shl 1) or ((v shr 1) and 0x5555555555555555'u64)
  v = ((v and 0x3333333333333333'u64) shl 2) or ((v shr 2) and 0x3333333333333333'u64)
  v = ((v and 0x0f0f0f0f0f0f0f0f'u64) shl 4) or ((v shr 4) and 0x0f0f0f0f0f0f0f0f'u64)
  v = ((v and 0x00ff00ff00ff00ff'u64) shl 8) or ((v shr 8) and 0x00ff00ff00ff00ff'u64)
  v = ((v and 0x0000ffff0000ffff'u64) shl 16) or ((v shr 16) and 0x0000ffff0000ffff'u64)
  (v shl 32) or (v shr 32)

func bmul64(x, y: uint64): uint64 =
  ## Carry-less 64-bit product, low 64 bits, from integer multiplications: the
  ## operands are split into four bit classes so that the sums of partial
  ## products never carry into a neighbouring bit of the same class.
  let x0 = x and 0x1111111111111111'u64
  let x1 = x and 0x2222222222222222'u64
  let x2 = x and 0x4444444444444444'u64
  let x3 = x and 0x8888888888888888'u64
  let y0 = y and 0x1111111111111111'u64
  let y1 = y and 0x2222222222222222'u64
  let y2 = y and 0x4444444444444444'u64
  let y3 = y and 0x8888888888888888'u64
  let z0 = (x0 * y0) xor (x1 * y3) xor (x2 * y2) xor (x3 * y1)
  let z1 = (x0 * y1) xor (x1 * y0) xor (x2 * y3) xor (x3 * y2)
  let z2 = (x0 * y2) xor (x1 * y1) xor (x2 * y0) xor (x3 * y3)
  let z3 = (x0 * y3) xor (x1 * y2) xor (x2 * y1) xor (x3 * y0)
  (z0 and 0x1111111111111111'u64) or (z1 and 0x2222222222222222'u64) or
    (z2 and 0x4444444444444444'u64) or (z3 and 0x8888888888888888'u64)

func mulGf128(x, h: Gf128): Gf128 =
  ## Multiplication in GF(2^128) with the GCM bit order, constant time. Three
  ## 64-bit carry-less products (Karatsuba) for the low halves, and the same
  ## on bit-reversed inputs for the high halves.
  let h0 = h.lo
  let h1 = h.hi
  let h0r = rev64(h0)
  let h1r = rev64(h1)
  let h2 = h0 xor h1
  let h2r = h0r xor h1r
  let y0 = x.lo
  let y1 = x.hi
  let y0r = rev64(y0)
  let y1r = rev64(y1)
  let y2 = y0 xor y1
  let y2r = y0r xor y1r
  var z0 = bmul64(y0, h0)
  var z1 = bmul64(y1, h1)
  var z2 = bmul64(y2, h2)
  var z0h = bmul64(y0r, h0r)
  var z1h = bmul64(y1r, h1r)
  var z2h = bmul64(y2r, h2r)
  z2 = z2 xor z0 xor z1
  z2h = z2h xor z0h xor z1h
  z0h = rev64(z0h) shr 1
  z1h = rev64(z1h) shr 1
  z2h = rev64(z2h) shr 1
  var v0 = z0
  var v1 = z0h xor z2
  var v2 = z1 xor z2h
  var v3 = z1h
  v3 = (v3 shl 1) or (v2 shr 63)
  v2 = (v2 shl 1) or (v1 shr 63)
  v1 = (v1 shl 1) or (v0 shr 63)
  v0 = v0 shl 1
  v2 = v2 xor v0 xor (v0 shr 1) xor (v0 shr 2) xor (v0 shr 7)
  v1 = v1 xor (v0 shl 63) xor (v0 shl 62) xor (v0 shl 57)
  v3 = v3 xor v1 xor (v1 shr 1) xor (v1 shr 2) xor (v1 shr 7)
  v2 = v2 xor (v1 shl 63) xor (v1 shl 62) xor (v1 shl 57)
  result.hi = v3
  result.lo = v2

func putBe64(b: var array[16, byte], i: int, v: uint64)

when simdBuild:
  func ghashHw(h: Gf128, aad, ct: openArray[byte]): Gf128 =
    var hb: array[16, byte]
    putBe64(hb, 0, h.hi)
    putBe64(hb, 8, h.lo)
    var htab: array[128, byte]
    ghashInitRaw(addr hb[0], addr htab[0])
    var y: array[16, byte]
    template feed(data: openArray[byte]) =
      let whole = data.len div 16
      if whole > 0: ghashBlocksRaw(addr y[0], addr htab[0], unsafeAddr data[0], csize_t(whole))
      if data.len mod 16 != 0:
        var tail: array[16, byte]
        for j in 0 ..< data.len mod 16: tail[j] = data[whole * 16 + j]
        ghashBlocksRaw(addr y[0], addr htab[0], addr tail[0], 1)
    feed(aad)
    feed(ct)
    var lens: array[16, byte]
    putBe64(lens, 0, uint64(aad.len) * 8)
    putBe64(lens, 8, uint64(ct.len) * 8)
    ghashBlocksRaw(addr y[0], addr htab[0], addr lens[0], 1)
    (be64(y, 0), be64(y, 8))

func ghash(h: Gf128, aad, ct: openArray[byte]): Gf128 =
  when simdBuild:
    if usePclmul(): return ghashHw(h, aad, ct)
  var y: Gf128
  template absorb(data: openArray[byte]) =
    var i = 0
    while i < data.len:
      var blk: array[16, byte]
      for j in 0 ..< min(16, data.len - i): blk[j] = data[i + j]
      y.hi = y.hi xor be64(blk, 0)
      y.lo = y.lo xor be64(blk, 8)
      y = mulGf128(y, h)
      i += 16
  absorb(aad)
  absorb(ct)
  y.hi = y.hi xor (uint64(aad.len) * 8)
  y.lo = y.lo xor (uint64(ct.len) * 8)
  mulGf128(y, h)

func putBe64(b: var array[16, byte], i: int, v: uint64) =
  for j in 0 ..< 8: b[i + j] = byte((v shr (56 - 8 * j)) and 0xff)

func counterXor(k: AesKey, j0: array[16, byte], data: openArray[byte]): seq[byte] =
  ## GCTR starting at inc32(J0), as GCM encrypts the payload; four counter
  ## blocks are encrypted per call.
  result = newSeq[byte](data.len)
  var n = (uint32(j0[12]) shl 24) or (uint32(j0[13]) shl 16) or (uint32(j0[14]) shl 8) or uint32(j0[15])
  when simdBuild:
    if data.len > 0 and useAesNi():
      var done = 0
      if data.len >= 256 and hasFeatures(FeatVaes):
        done = data.len - data.len mod 256
        aesCtrVaesRaw(unsafeAddr k.round[0], cint(k.round.len - 1), unsafeAddr j0[0], cuint(n + 1),
                      unsafeAddr data[0], addr result[0], csize_t(done))
      if done < data.len:
        aesCtrRaw(unsafeAddr k.round[0], cint(k.round.len - 1), unsafeAddr j0[0], cuint(n + 1 + uint32(done div 16)),
                  unsafeAddr data[done], addr result[done], csize_t(data.len - done))
      return
  var i = 0
  while i < data.len:
    var ks: array[64, byte]
    for q in 0 ..< 4:
      inc n
      for j in 0 ..< 12: ks[16 * q + j] = j0[j]
      for j in 0 ..< 4: ks[16 * q + 12 + j] = byte((n shr (24 - 8 * j)) and 0xff)
    encryptBlocks(k, ks)
    for j in 0 ..< min(64, data.len - i): result[i + j] = data[i + j] xor ks[j]
    wipe(ks)
    i += 64

func initial(k: AesKey, h: Gf128, nonce: openArray[byte]): array[16, byte] =
  if nonce.len == 12:
    for i in 0 ..< 12: result[i] = nonce[i]
    result[15] = 1
  else:
    # J0 = GHASH(nonce padded to a block, then 64 zero bits and the 64-bit
    # bit length of the nonce).
    var y: Gf128
    var i = 0
    while i < nonce.len:
      var blk: array[16, byte]
      for j in 0 ..< min(16, nonce.len - i): blk[j] = nonce[i + j]
      y.hi = y.hi xor be64(blk, 0)
      y.lo = y.lo xor be64(blk, 8)
      y = mulGf128(y, h)
      i += 16
    y.lo = y.lo xor (uint64(nonce.len) * 8)
    y = mulGf128(y, h)
    putBe64(result, 0, y.hi)
    putBe64(result, 8, y.lo)

func hashKey(k: AesKey): Gf128 =
  let z = encryptBlock(k, [0'u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
  (be64(z, 0), be64(z, 8))

func tagFor(k: AesKey, h: Gf128, j0: array[16, byte], aad, ct: openArray[byte]): array[16, byte] =
  let s = ghash(h, aad, ct)
  let e = encryptBlock(k, j0)
  var t: array[16, byte]
  putBe64(t, 0, s.hi)
  putBe64(t, 8, s.lo)
  for i in 0 ..< 16: result[i] = t[i] xor e[i]

when simdBuild:
  func gcmFused(key: AesKey, h: Gf128, j0: array[16, byte], data, aad: openArray[byte],
                encrypt: bool): tuple[output: seq[byte], tag: array[16, byte]] =
    ## Counter mode and GHASH in one pass. `data` is the plaintext when
    ## encrypting and the ciphertext when decrypting; the tag covers the
    ## ciphertext either way.
    var hb: array[16, byte]
    putBe64(hb, 0, h.hi)
    putBe64(hb, 8, h.lo)
    var htab: array[128, byte]
    ghashInitRaw(addr hb[0], addr htab[0])
    var y: array[16, byte]
    template feed(d: openArray[byte]) =
      let whole16 = d.len div 16
      if whole16 > 0: ghashBlocksRaw(addr y[0], addr htab[0], unsafeAddr d[0], csize_t(whole16))
      if d.len mod 16 != 0:
        var tail: array[16, byte]
        for j in 0 ..< d.len mod 16: tail[j] = d[whole16 * 16 + j]
        ghashBlocksRaw(addr y[0], addr htab[0], addr tail[0], 1)
    feed(aad)
    result.output = newSeq[byte](data.len)
    let n = (uint32(j0[12]) shl 24) or (uint32(j0[13]) shl 16) or (uint32(j0[14]) shl 8) or uint32(j0[15])
    let whole = data.len - data.len mod 128
    let nr = cint(key.round.len - 1)
    if whole > 0:
      if hasFeatures(FeatVaes or FeatVpclmul):
        gcmCryptVaesRaw(unsafeAddr key.round[0], nr, unsafeAddr j0[0], cuint(n + 1), addr htab[0], addr y[0],
                        unsafeAddr data[0], addr result.output[0], csize_t(whole), cint(encrypt))
      else:
        gcmCryptRaw(unsafeAddr key.round[0], nr, unsafeAddr j0[0], cuint(n + 1), addr htab[0], addr y[0],
                    unsafeAddr data[0], addr result.output[0], csize_t(whole), cint(encrypt))
    if whole < data.len:
      if not encrypt: feed(data.toOpenArray(whole, data.high))
      aesCtrRaw(unsafeAddr key.round[0], nr, unsafeAddr j0[0], cuint(n + 1 + uint32(whole div 16)),
                unsafeAddr data[whole], addr result.output[whole], csize_t(data.len - whole))
      if encrypt: feed(result.output.toOpenArray(whole, data.high))
    var lens: array[16, byte]
    putBe64(lens, 0, uint64(aad.len) * 8)
    putBe64(lens, 8, uint64(data.len) * 8)
    ghashBlocksRaw(addr y[0], addr htab[0], addr lens[0], 1)
    let e = encryptBlock(key, j0)
    for i in 0 ..< 16: result.tag[i] = y[i] xor e[i]
    wipe(hb)

func gcmSeal*(key: AesKey, nonce, plaintext: openArray[byte], aad: openArray[byte] = []): seq[byte] =
  ## ciphertext || 16-byte tag. A 12-byte nonce is the standard choice and must
  ## never repeat under one key; other lengths follow SP 800-38D.
  if nonce.len == 0: raise newException(AeadError, "GCM nonce must not be empty")
  let h = hashKey(key)
  let j0 = initial(key, h, nonce)
  when simdBuild:
    if plaintext.len >= 128 and useAesNi() and usePclmul():
      let (ct, tag) = gcmFused(key, h, j0, plaintext, aad, true)
      result = ct
      result.add tag
      return
  result = counterXor(key, j0, plaintext)
  result.add tagFor(key, h, j0, aad, result)

func gcmOpen*(key: AesKey, nonce, sealed: openArray[byte], aad: openArray[byte] = []): seq[byte] =
  ## Plaintext, or `AeadError` when the tag does not match. The tag is compared
  ## in constant time and no plaintext is returned on failure.
  if nonce.len == 0: raise newException(AeadError, "GCM nonce must not be empty")
  if sealed.len < 16: raise newException(AeadError, "message is shorter than the tag")
  let h = hashKey(key)
  let j0 = initial(key, h, nonce)
  let ct = sealed[0 ..< sealed.len - 16]
  when simdBuild:
    if ct.len >= 128 and useAesNi() and usePclmul():
      var (pt, tag) = gcmFused(key, h, j0, ct, aad, false)
      var same = 0'u8
      for i in 0 ..< 16: same = same or (tag[i] xor sealed[sealed.len - 16 + i])
      if same != 0:
        wipe(pt)
        raise newException(AeadError, "authentication failed")
      return pt
  let expected = tagFor(key, h, j0, aad, ct)
  var diff = 0'u8
  for i in 0 ..< 16: diff = diff or (expected[i] xor sealed[sealed.len - 16 + i])
  if diff != 0: raise newException(AeadError, "authentication failed")
  counterXor(key, j0, ct)
