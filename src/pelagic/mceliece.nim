## Classic McEliece key encapsulation (the round 4 submission): mceliece348864, mceliece460896,
## mceliece6688128, mceliece6960119 and mceliece8192128, each with the
## semi-systematic variant (the "f" sets). The plain and "f" sets use the same
## key formats and decapsulation.
##
## Key generation includes the rejection loops of the specification, so a given
## seed gives fixed keys. Randomness for encapsulation is read from a
## caller-supplied byte string in the order the specification draws it.
##
## Status: experimental, not audited. Keys are large (up to 1.4 MB public key).

import ./[keccak, entropy, wipe]

type
  McElieceError* = object of CatchableError

  McParams* = object
    name*: string
    gfbits*: int
    n*: int
    t*: int
    semi: bool
    yTaps: array[4, tuple[pos, coeff: int]]   ## F(y) = y^t + sum coeff y^pos
    yCount: int

const
  Mce348864* = McParams(name: "mceliece348864", gfbits: 12, n: 3488, t: 64, yCount: 3,
    yTaps: [(3, 1), (1, 1), (0, 2), (0, 0)])
  Mce348864f* = McParams(name: "mceliece348864f", gfbits: 12, n: 3488, t: 64, semi: true, yCount: 3,
    yTaps: [(3, 1), (1, 1), (0, 2), (0, 0)])
  Mce460896* = McParams(name: "mceliece460896", gfbits: 13, n: 4608, t: 96, yCount: 4,
    yTaps: [(10, 1), (9, 1), (6, 1), (0, 1)])
  Mce460896f* = McParams(name: "mceliece460896f", gfbits: 13, n: 4608, t: 96, semi: true, yCount: 4,
    yTaps: [(10, 1), (9, 1), (6, 1), (0, 1)])
  Mce6688128* = McParams(name: "mceliece6688128", gfbits: 13, n: 6688, t: 128, yCount: 4,
    yTaps: [(7, 1), (2, 1), (1, 1), (0, 1)])
  Mce6688128f* = McParams(name: "mceliece6688128f", gfbits: 13, n: 6688, t: 128, semi: true, yCount: 4,
    yTaps: [(7, 1), (2, 1), (1, 1), (0, 1)])
  Mce6960119* = McParams(name: "mceliece6960119", gfbits: 13, n: 6960, t: 119, yCount: 2,
    yTaps: [(8, 1), (0, 1), (0, 0), (0, 0)])
  Mce6960119f* = McParams(name: "mceliece6960119f", gfbits: 13, n: 6960, t: 119, semi: true, yCount: 2,
    yTaps: [(8, 1), (0, 1), (0, 0), (0, 0)])
  Mce8192128* = McParams(name: "mceliece8192128", gfbits: 13, n: 8192, t: 128, yCount: 4,
    yTaps: [(7, 1), (2, 1), (1, 1), (0, 1)])
  Mce8192128f* = McParams(name: "mceliece8192128f", gfbits: 13, n: 8192, t: 128, semi: true, yCount: 4,
    yTaps: [(7, 1), (2, 1), (1, 1), (0, 1)])

func rows(p: McParams): int = p.t * p.gfbits
func cols(p: McParams): int = p.n - p.rows
func rowBytes(p: McParams): int = (p.cols + 7) div 8
func condBytes(p: McParams): int = (1 shl (p.gfbits - 4)) * (2 * p.gfbits - 1)
func irrBytes(p: McParams): int = 2 * p.t
func size(p: McParams): int = 1 shl p.gfbits

func publicKeyBytes*(p: McParams): int = p.rows * p.rowBytes
func secretKeyBytes*(p: McParams): int = 40 + p.irrBytes + p.condBytes + p.n div 8
func ciphertextBytes*(p: McParams): int = (p.rows + 7) div 8
func sharedSecretBytes*(p: McParams): int = 32

type Gf = uint16

func gfMask(p: McParams): uint32 = (1'u32 shl p.gfbits) - 1

func loadGf(p: McParams, b: openArray[byte], i: int): Gf =
  Gf((uint32(b[i + 1]) shl 8 or uint32(b[i])) and p.gfMask)

func storeGf(b: var openArray[byte], i: int, a: Gf) =
  b[i] = byte(a and 0xff)
  b[i + 1] = byte(a shr 8)

func load4(b: openArray[byte], i: int): uint32 =
  uint32(b[i]) or (uint32(b[i + 1]) shl 8) or (uint32(b[i + 2]) shl 16) or (uint32(b[i + 3]) shl 24)

func bitrev(p: McParams, a: Gf): Gf =
  var x = uint32(a)
  var r = 0'u32
  for i in 0 ..< p.gfbits:
    r = (r shl 1) or ((x shr i) and 1)
  Gf(r)

func gfIsZero(a: Gf): Gf = Gf((uint32(a) - 1) shr 19)

func gfMul(p: McParams, a, b: Gf): Gf =
  ## Multiplication in GF(2^gfbits): x^12 = x^3 + 1, or x^13 = x^4 + x^3 + x + 1.
  let m = p.gfbits
  var acc = 0'u64
  for i in 0 ..< m:
    acc = acc xor ((uint64(a) shl i) * uint64((uint32(b) shr i) and 1))
  let low = if m == 12: 0b1001'u64 else: 0b11011'u64
  for pos in countdown(2 * m - 2, m):
    let bit = (acc shr pos) and 1
    acc = acc xor ((0'u64 - bit) and ((1'u64 shl pos) xor (low shl (pos - m))))
  Gf(acc and uint64(p.gfMask))

func gfInv(p: McParams, a: Gf): Gf =
  ## a^(2^m - 2), with a fixed sequence of operations (0 maps to 0).
  var r = a
  for i in 1 ..< p.gfbits - 1:
    r = p.gfMul(p.gfMul(r, r), a)
  p.gfMul(r, r)

func gfFrac(p: McParams, den, num: Gf): Gf = p.gfMul(p.gfInv(den), num)

func polyMul(p: McParams, a, b: seq[Gf]): seq[Gf] =
  ## Product in GF(2^m)[y] / F(y), with F chosen by the parameter set.
  let t = p.t
  var prod = newSeq[Gf](2 * t - 1)
  for i in 0 ..< t:
    for j in 0 ..< t:
      prod[i + j] = prod[i + j] xor p.gfMul(a[i], b[j])
  for i in countdown(2 * (t - 1), t):
    for k in 0 ..< p.yCount:
      let (pos, coeff) = p.yTaps[k]
      prod[i - t + pos] = prod[i - t + pos] xor (if coeff == 1: prod[i] else: p.gfMul(prod[i], Gf(coeff)))
  prod.setLen(t)
  prod

func evalPoly(p: McParams, f: openArray[Gf], a: Gf): Gf =
  result = f[p.t]
  for i in countdown(p.t - 1, 0):
    result = p.gfMul(result, a) xor f[i]

func ctSwapSort[T: int32 | uint64](a: var seq[T]) =
  ## Bitonic sorting network: the same comparisons for every input.
  let n = a.len
  var k = 2
  while k <= n:
    var j = k shr 1
    while j >= 1:
      for i in 0 ..< n:
        let l = i xor j
        if l > i:
          let x = a[i]
          let y = a[l]
          when T is int32:
            let m = T(ashr(int64(y) - int64(x), 63))
          else:
            let m = 0'u64 - (((not y and x) or (not (x xor y) and (y - x))) shr 63)
          let d = m and (x xor y)
          if (i and k) == 0:
            a[i] = x xor d
            a[l] = y xor d
          else:
            a[i] = y xor d
            a[l] = x xor d
      j = j shr 1
    k = k shl 1

func i32(x: uint32): int32 = cast[int32](x)
func u32(x: int32): uint32 = cast[uint32](x)

func min32(a, b: int32): int32 =
  let d = ashr(int64(a) - int64(b), 63)
  int32(int64(b) xor (int64(a xor b) and d))

func cbrecursion(outp: var seq[byte], pos0, step: int, pi: seq[int16], w, n: int) =
  var pos = pos0
  if w == 1:
    outp[pos shr 3] = outp[pos shr 3] xor byte(uint32(pi[0]) shl (pos and 7))
    return
  var A = newSeq[int32](n)
  var B = newSeq[int32](n)
  for x in 0 ..< n:
    A[x] = i32((uint32(pi[x] xor 1) shl 16) or uint32(pi[x xor 1]))
  ctSwapSort(A)
  for x in 0 ..< n:
    let px = A[x] and 0xffff
    let cx = min32(px, int32(x))
    B[x] = i32((u32(px) shl 16) or u32(cx))
  for x in 0 ..< n:
    A[x] = i32((u32(A[x]) shl 16) or uint32(x))
  ctSwapSort(A)
  for x in 0 ..< n:
    A[x] = i32((u32(A[x]) shl 16) + u32(ashr(B[x], 16)))
  ctSwapSort(A)
  if w <= 10:
    for x in 0 ..< n:
      B[x] = ((A[x] and 0xffff) shl 10) or (B[x] and 0x3ff)
    for i in 1 ..< w - 1:
      for x in 0 ..< n:
        A[x] = i32(((u32(B[x]) and not 0x3ff'u32) shl 6) or uint32(x))
      ctSwapSort(A)
      for x in 0 ..< n:
        A[x] = i32((u32(A[x]) shl 20) or u32(B[x]))
      ctSwapSort(A)
      for x in 0 ..< n:
        let ppcpx = A[x] and 0xfffff
        let ppcx = (A[x] and 0xffc00) or (B[x] and 0x3ff)
        B[x] = min32(ppcx, ppcpx)
    for x in 0 ..< n:
      B[x] = B[x] and 0x3ff
  else:
    for x in 0 ..< n:
      B[x] = i32((u32(A[x]) shl 16) or u32(B[x] and 0xffff))
    for i in 1 ..< w - 1:
      for x in 0 ..< n:
        A[x] = i32((u32(B[x]) and not 0xffff'u32) or uint32(x))
      ctSwapSort(A)
      for x in 0 ..< n:
        A[x] = i32((u32(A[x]) shl 16) or u32(B[x] and 0xffff))
      if i < w - 2:
        for x in 0 ..< n:
          B[x] = i32((u32(A[x]) and not 0xffff'u32) or u32(ashr(B[x], 16)))
        ctSwapSort(B)
        for x in 0 ..< n:
          B[x] = i32((u32(B[x]) shl 16) or (u32(A[x]) and 0xffff'u32))
      ctSwapSort(A)
      for x in 0 ..< n:
        let cpx = i32((u32(B[x]) and not 0xffff'u32) or (u32(A[x]) and 0xffff'u32))
        B[x] = min32(B[x], cpx)
    for x in 0 ..< n:
      B[x] = B[x] and 0xffff
  for x in 0 ..< n:
    A[x] = i32((uint32(int32(pi[x])) shl 16) + uint32(x))
  ctSwapSort(A)
  for j in 0 ..< n div 2:
    let x = 2 * j
    let fj = B[x] and 1
    let fx = int32(x) + fj
    let fx1 = fx xor 1
    outp[pos shr 3] = outp[pos shr 3] xor byte(uint32(fj) shl (pos and 7))
    pos += step
    B[x] = i32((u32(A[x]) shl 16) or u32(fx))
    B[x + 1] = i32((u32(A[x + 1]) shl 16) or u32(fx1))
  ctSwapSort(B)
  pos += (2 * w - 3) * step * (n div 2)
  for k in 0 ..< n div 2:
    let y = 2 * k
    let lk = B[y] and 1
    let ly = int32(y) + lk
    let ly1 = ly xor 1
    outp[pos shr 3] = outp[pos shr 3] xor byte(uint32(lk) shl (pos and 7))
    pos += step
    A[y] = i32((u32(ly) shl 16) or u32(B[y] and 0xffff))
    A[y + 1] = i32((u32(ly1) shl 16) or u32(B[y + 1] and 0xffff))
  ctSwapSort(A)
  pos -= (2 * w - 2) * step * (n div 2)
  var q = newSeq[int16](n)
  for j in 0 ..< n div 2:
    q[j] = int16((A[2 * j] and 0xffff) shr 1)
    q[j + n div 2] = int16((A[2 * j + 1] and 0xffff) shr 1)
  cbrecursion(outp, pos, step * 2, q[0 ..< n div 2], w - 1, n div 2)
  cbrecursion(outp, pos + step, step * 2, q[n div 2 ..< n], w - 1, n div 2)

func applyLayer(a: var seq[Gf], cb: openArray[byte], cbOffset, s, n: int) =
  ## One layer of the Benes network: swaps a[i + j] and a[i + j + stride] where
  ## the next control bit is set.
  let stride = 1 shl s
  var index = 0
  var i = 0
  while i < n:
    for j in 0 ..< stride:
      let bit = (cb[cbOffset + (index shr 3)] shr (index and 7)) and 1
      let m = Gf(0'u16 - Gf(bit))
      let d = (a[i + j] xor a[i + j + stride]) and m
      a[i + j] = a[i + j] xor d
      a[i + j + stride] = a[i + j + stride] xor d
      inc index
    i += 2 * stride

func applyBenes(a: var seq[Gf], cb: openArray[byte], w, n: int) =
  var off = 0
  for s in 0 ..< w:
    applyLayer(a, cb, off, s, n)
    off += n shr 4
  for s in countdown(w - 2, 0):
    applyLayer(a, cb, off, s, n)
    off += n shr 4

func controlBitsFromPermutation(pi: seq[int16], w, n: int): seq[byte] =
  ## Control bits of the Benes network that realises `pi` (n = 2^w). Repeats
  ## until the network reproduces the permutation, as the reference does.
  let outLen = (((2 * w - 1) * n div 2) + 7) div 8
  while true:
    result = newSeq[byte](outLen)
    cbrecursion(result, 0, 1, pi, w, n)
    var test = newSeq[Gf](n)
    for i in 0 ..< n: test[i] = Gf(i)
    applyBenes(test, result, w, n)
    var diff = 0'u16
    for i in 0 ..< n: diff = diff or (uint16(pi[i]) xor test[i])
    if diff == 0: return

func supportGen(p: McParams, cond: openArray[byte]): seq[Gf] =
  ## The support L: the first n entries of the field elements in bit-reversed
  ## order, moved by the permutation the control bits describe.
  var a = newSeq[Gf](p.size)
  for i in 0 ..< p.size: a[i] = p.bitrev(Gf(i))
  applyBenes(a, cond, p.gfbits, p.size)
  a.setLen(p.n)
  a

func genpolyGen(p: McParams, f: seq[Gf]): tuple[ok: bool, poly: seq[Gf]] =
  ## The minimal polynomial of f over GF(2^m)[y]/F(y), by Gaussian elimination.
  let t = p.t
  var mat = newSeq[seq[Gf]](t + 1)
  for i in 0 .. t: mat[i] = newSeq[Gf](t)
  mat[0][0] = 1
  mat[1] = f
  for j in 2 .. t: mat[j] = p.polyMul(mat[j - 1], f)
  for j in 0 ..< t:
    for k in j + 1 ..< t:
      let mask = gfIsZero(mat[j][j])
      for c in j .. t: mat[c][j] = mat[c][j] xor (mat[c][k] and mask)
    if mat[j][j] == 0: return
    let inv = p.gfInv(mat[j][j])
    for c in j .. t: mat[c][j] = p.gfMul(mat[c][j], inv)
    for k in 0 ..< t:
      if k != j:
        let tv = mat[j][k]
        for c in j .. t: mat[c][k] = mat[c][k] xor p.gfMul(mat[c][j], tv)
  (true, mat[t])

type BitMatrix = object
  words: int
  data: seq[uint64]

func bit(m: BitMatrix, row, col: int): uint64 =
  (m.data[row * m.words + (col shr 6)] shr (col and 63)) and 1

func xorRow(m: var BitMatrix, dst, src: int, mask: uint64) =
  let d = dst * m.words
  let s = src * m.words
  for c in 0 ..< m.words:
    m.data[d + c] = m.data[d + c] xor (m.data[s + c] and mask)

func window(m: BitMatrix, row, start: int): uint64 =
  ## 64 bits of a row beginning at column `start`.
  let base = row * m.words
  let w = start shr 6
  let sh = start and 63
  result = m.data[base + w] shr sh
  if sh != 0 and w + 1 < m.words:
    result = result or (m.data[base + w + 1] shl (64 - sh))

func setWindow(m: var BitMatrix, row, start: int, v: uint64) =
  let base = row * m.words
  let w = start shr 6
  let sh = start and 63
  if sh == 0:
    m.data[base + w] = v
  else:
    let lowKeep = (1'u64 shl sh) - 1
    m.data[base + w] = (m.data[base + w] and lowKeep) or (v shl sh)
    if w + 1 < m.words:
      let highKeep = not ((1'u64 shl sh) - 1)
      m.data[base + w + 1] = (m.data[base + w + 1] and highKeep) or (v shr (64 - sh))

func ctz64(x: uint64): int =
  var m = 0'u64
  for i in 0 ..< 64:
    let b = (x shr i) and 1
    m = m or b
    result += int((m xor 1) and (b xor 1))

func sameMask(x, y: int): uint64 =
  let m = uint64(x xor y)
  0'u64 - ((m - 1) shr 63)

func movColumns(p: McParams, m: var BitMatrix, pi: var seq[int16]): tuple[ok: bool, pivots: uint64] =
  ## The semi-systematic form: moves the last 32 pivot columns so that they sit
  ## in the 64-column window that starts 32 columns before the end of the
  ## identity part.
  let row = p.rows - 32
  var buf: array[32, uint64]
  var ctzList: array[32, int]
  for i in 0 ..< 32: buf[i] = m.window(row + i, row)
  var pivots = 0'u64
  for i in 0 ..< 32:
    var t = buf[i]
    for j in i + 1 ..< 32: t = t or buf[j]
    if t == 0: return
    let s = ctz64(t)
    ctzList[i] = s
    pivots = pivots or (1'u64 shl s)
    for j in i + 1 ..< 32:
      let mask = ((buf[i] shr s) and 1) - 1
      buf[i] = buf[i] xor (buf[j] and mask)
    for j in i + 1 ..< 32:
      let mask = 0'u64 - ((buf[j] shr s) and 1)
      buf[j] = buf[j] xor (buf[i] and mask)
  for j in 0 ..< 32:
    for k in j + 1 ..< 64:
      let d = uint64(uint16(pi[row + j] xor pi[row + k])) and sameMask(k, ctzList[j])
      pi[row + j] = int16(uint16(pi[row + j]) xor uint16(d))
      pi[row + k] = int16(uint16(pi[row + k]) xor uint16(d))
  for i in 0 ..< p.rows:
    var t = m.window(i, row)
    for j in 0 ..< 32:
      var d = (t shr j) xor (t shr ctzList[j])
      d = d and 1
      t = t xor (d shl ctzList[j])
      t = t xor (d shl j)
    m.setWindow(i, row, t)
  (true, pivots)

func pkGen(p: McParams, irr: seq[Gf], perm: seq[uint32], pi: var seq[int16]):
    tuple[ok: bool, pk: seq[byte], pivots: uint64] =
  let size = p.size
  var g = newSeq[Gf](p.t + 1)
  for i in 0 ..< p.t: g[i] = irr[i]
  g[p.t] = 1
  var buf = newSeq[uint64](size)
  for i in 0 ..< size: buf[i] = (uint64(perm[i]) shl 31) or uint64(i)
  ctSwapSort(buf)
  for i in 1 ..< size:
    if (buf[i - 1] shr 31) == (buf[i] shr 31): return
  pi = newSeq[int16](size)
  for i in 0 ..< size: pi[i] = int16(buf[i] and uint64(p.gfMask))
  var L = newSeq[Gf](p.n)
  for i in 0 ..< p.n: L[i] = p.bitrev(Gf(pi[i]))
  var inv = newSeq[Gf](p.n)
  for i in 0 ..< p.n: inv[i] = p.gfInv(p.evalPoly(g, L[i]))
  let nrows = p.rows
  var m = BitMatrix(words: (p.n + 63) div 64)
  m.data = newSeq[uint64](nrows * m.words)
  for i in 0 ..< p.t:
    for j in 0 ..< p.n:
      for k in 0 ..< p.gfbits:
        let b = uint64((inv[j] shr k) and 1)
        m.data[(i * p.gfbits + k) * m.words + (j shr 6)] = m.data[(i * p.gfbits + k) * m.words + (j shr 6)] or (b shl (j and 63))
    for j in 0 ..< p.n: inv[j] = p.gfMul(inv[j], L[j])
  var pivots = 0xFFFFFFFF'u64
  for row in 0 ..< nrows:
    if p.semi and row == nrows - 32:
      let r = p.movColumns(m, pi)
      if not r.ok: return
      pivots = r.pivots
    for k in row + 1 ..< nrows:
      let mask = 0'u64 - (m.bit(row, row) xor m.bit(k, row))
      m.xorRow(row, k, mask)
    if m.bit(row, row) == 0: return
    for k in 0 ..< nrows:
      if k != row:
        m.xorRow(k, row, 0'u64 - m.bit(k, row))
  let rb = p.rowBytes
  var pk = newSeq[byte](nrows * rb)
  for i in 0 ..< nrows:
    for j in 0 ..< rb:
      pk[i * rb + j] = byte(m.window(i, nrows + 8 * j) and 0xff)
    let extra = rb * 8 - p.cols
    if extra > 0:
      pk[i * rb + rb - 1] = pk[i * rb + rb - 1] and byte(0xff'u32 shr extra)
  (true, pk, pivots)

func keyPairFromSeed(p: McParams, delta: openArray[byte]): tuple[pk, sk: seq[byte]] =
  doAssert delta.len == 32
  let size = p.size
  let rLen = p.n div 8 + size * 4 + p.t * 2 + 32
  var seed = newSeq[byte](33)
  seed[0] = 64
  for i in 0 ..< 32: seed[1 + i] = delta[i]
  result.sk = newSeq[byte](p.secretKeyBytes)
  while true:
    var r = shake256(seed, rLen)
    var skPos = 0
    for i in 0 ..< 32: result.sk[i] = seed[1 + i]
    skPos = 40
    for i in 0 ..< 32: seed[1 + i] = r[rLen - 32 + i]
    var rp = rLen - 32 - p.t * 2
    var f = newSeq[Gf](p.t)
    for i in 0 ..< p.t: f[i] = p.loadGf(r, rp + 2 * i)
    let gp = p.genpolyGen(f)
    if not gp.ok:
      wipe(r)
      continue
    for i in 0 ..< p.t: storeGf(result.sk, skPos + 2 * i, gp.poly[i])
    skPos += p.irrBytes
    rp -= size * 4
    var perm = newSeq[uint32](size)
    for i in 0 ..< size: perm[i] = load4(r, rp + 4 * i)
    var pi: seq[int16]
    let pg = p.pkGen(gp.poly, perm, pi)
    if not pg.ok:
      wipe(r)
      continue
    result.pk = pg.pk
    let cb = controlBitsFromPermutation(pi, p.gfbits, size)
    for i in 0 ..< cb.len: result.sk[skPos + i] = cb[i]
    skPos += p.condBytes
    rp -= p.n div 8
    for i in 0 ..< p.n div 8: result.sk[skPos + i] = r[rp + i]
    for i in 0 ..< 8: result.sk[32 + i] = byte((pg.pivots shr (8 * i)) and 0xff)
    wipe(r)
    wipe(f)
    wipe(perm)
    return

proc keyGenDerand*(p: McParams, seed: openArray[byte]): tuple[publicKey, secretKey: seq[byte]] =
  ## Key pair from a 32-byte seed. Use `keyGen` unless you need reproducible keys.
  if seed.len != 32: raise newException(McElieceError, "the seed must be 32 bytes")
  let kp = p.keyPairFromSeed(seed)
  (kp.pk, kp.sk)

proc keyGen*(p: McParams): tuple[publicKey, secretKey: seq[byte]] =
  var seed = randomBytes(32)
  result = keyGenDerand(p, seed)
  wipe(seed)

func parity(x: uint64): uint64 =
  var v = x
  v = v xor (v shr 32)
  v = v xor (v shr 16)
  v = v xor (v shr 8)
  v = v xor (v shr 4)
  v = v xor (v shr 2)
  v = v xor (v shr 1)
  v and 1

func syndrome(p: McParams, pk, e: openArray[byte]): seq[byte] =
  let rb = p.rowBytes
  result = newSeq[byte]((p.rows + 7) div 8)
  var tail = newSeq[byte](rb)
  var ev = BitMatrix(words: (p.n + 63) div 64)
  ev.data = newSeq[uint64](ev.words)
  for i in 0 ..< p.n div 8: ev.data[i shr 3] = ev.data[i shr 3] or (uint64(e[i]) shl (8 * (i and 7)))
  for j in 0 ..< rb: tail[j] = byte(ev.window(0, p.rows + 8 * j) and 0xff)
  let extra = rb * 8 - p.cols
  if extra > 0: tail[rb - 1] = tail[rb - 1] and byte(0xff'u32 shr extra)
  for i in 0 ..< p.rows:
    var acc = 0'u64
    for j in 0 ..< rb: acc = acc xor uint64(pk[i * rb + j] and tail[j])
    var b = parity(acc)
    b = b xor ((uint64(e[i shr 3]) shr (i and 7)) and 1)
    result[i shr 3] = result[i shr 3] or byte(b shl (i and 7))

func sameByteMask(x, y: int): byte =
  var m = uint32(x xor y)
  m -= 1
  m = m shr 31
  byte((0'u32 - m) and 0xff)

func genE(p: McParams, rnd: openArray[byte], pos: var int): seq[byte] =
  var ind = newSeq[Gf](p.t)
  while true:
    if p.n == p.size:
      if pos + 2 * p.t > rnd.len: raise newException(McElieceError, "not enough randomness")
      for i in 0 ..< p.t: ind[i] = p.loadGf(rnd, pos + 2 * i)
      pos += 2 * p.t
    else:
      if pos + 4 * p.t > rnd.len: raise newException(McElieceError, "not enough randomness")
      var count = 0
      var i = 0
      while i < 2 * p.t and count < p.t:
        let v = p.loadGf(rnd, pos + 2 * i)
        if int(v) < p.n:
          ind[count] = v
          inc count
        inc i
      pos += 4 * p.t
      if count < p.t: continue
    var eq = false
    for i in 1 ..< p.t:
      for j in 0 ..< i:
        if ind[i] == ind[j]: eq = true
    if not eq: break
  result = newSeq[byte](p.n div 8)
  var val = newSeq[byte](p.t)
  for j in 0 ..< p.t: val[j] = byte(1'u32 shl (ind[j] and 7))
  for i in 0 ..< p.n div 8:
    for j in 0 ..< p.t:
      result[i] = result[i] or (val[j] and sameByteMask(i, int(ind[j] shr 3)))

func checkPkPadding(p: McParams, pk: openArray[byte]): bool =
  if p.cols mod 8 == 0: return true
  var b = 0'u8
  let rb = p.rowBytes
  for i in 0 ..< p.rows: b = b or pk[i * rb + rb - 1]
  (b shr (p.cols mod 8)) == 0

func checkCtPadding(p: McParams, c: openArray[byte]): bool =
  if p.rows mod 8 == 0: return true
  (c[c.high] shr (p.rows mod 8)) == 0

proc encapsDerand*(p: McParams, publicKey, randomness: openArray[byte]):
    tuple[ciphertext, sharedSecret: seq[byte]] =
  ## Encapsulation with the randomness the reference would draw: for the sets
  ## with n < 2^m, 4t bytes per attempt, and 2t bytes per attempt otherwise;
  ## provide a few attempts' worth. Raises `McElieceError` for a public key of
  ## the wrong length or, for mceliece6960119, with non-zero padding bits.
  if publicKey.len != p.publicKeyBytes: raise newException(McElieceError, "public key has the wrong length")
  if not p.checkPkPadding(publicKey): raise newException(McElieceError, "public key padding is not zero")
  var pos = 0
  var e = p.genE(randomness, pos)
  result.ciphertext = p.syndrome(publicKey, e)
  var preimage = @[1'u8] & e & result.ciphertext
  result.sharedSecret = shake256(preimage, 32)
  wipe(e)
  wipe(preimage)

proc encaps*(p: McParams, publicKey: openArray[byte]): tuple[ciphertext, sharedSecret: seq[byte]] =
  ## Encapsulation with randomness from the operating system.
  var attempts = 64
  var rnd = randomBytes(attempts * 4 * p.t)
  result = encapsDerand(p, publicKey, rnd)
  wipe(rnd)

func synd(p: McParams, f, L: seq[Gf], r: openArray[byte]): seq[Gf] =
  result = newSeq[Gf](2 * p.t)
  for i in 0 ..< p.n:
    let c = Gf((r[i shr 3] shr (i and 7)) and 1)
    let e = p.evalPoly(f, L[i])
    var eInv = p.gfInv(p.gfMul(e, e))
    for j in 0 ..< 2 * p.t:
      result[j] = result[j] xor p.gfMul(eInv, c)
      eInv = p.gfMul(eInv, L[i])

func berlekampMassey(p: McParams, s: seq[Gf]): seq[Gf] =
  let t = p.t
  var C = newSeq[Gf](t + 1)
  var B = newSeq[Gf](t + 1)
  var T = newSeq[Gf](t + 1)
  var L = 0'u16
  var b: Gf = 1
  B[1] = 1
  C[0] = 1
  for N in 0 ..< 2 * t:
    var d: Gf = 0
    for i in 0 .. min(N, t): d = d xor p.gfMul(C[i], s[N - i])
    var mne = uint16(d)
    mne -= 1
    mne = mne shr 15
    mne -= 1
    var mle = uint16(N)
    mle -= 2 * L
    mle = mle shr 15
    mle -= 1
    mle = mle and mne
    for i in 0 .. t: T[i] = C[i]
    let f = p.gfFrac(b, d)
    for i in 0 .. t: C[i] = C[i] xor (p.gfMul(f, B[i]) and mne)
    L = (L and not mle) or ((uint16(N) + 1 - L) and mle)
    for i in 0 .. t: B[i] = (B[i] and not mle) or (T[i] and mle)
    b = (b and not mle) or (d and mle)
    for i in countdown(t, 1): B[i] = B[i - 1]
    B[0] = 0
  result = newSeq[Gf](t + 1)
  for i in 0 .. t: result[i] = C[t - i]

func decrypt(p: McParams, sk, c: openArray[byte]): tuple[ok: bool, e: seq[byte]] =
  ## `sk` is the secret key from byte 40: the Goppa polynomial, then the control bits.
  var r = newSeq[byte](p.n div 8)
  for i in 0 ..< (p.rows + 7) div 8: r[i] = c[i]
  var g = newSeq[Gf](p.t + 1)
  for i in 0 ..< p.t: g[i] = p.loadGf(sk, 2 * i)
  g[p.t] = 1
  let L = p.supportGen(sk.toOpenArray(p.irrBytes, sk.high))
  var s = p.synd(g, L, r)
  let locator = p.berlekampMassey(s)
  var e = newSeq[byte](p.n div 8)
  var w = 0
  for i in 0 ..< p.n:
    let img = p.evalPoly(locator, L[i])
    let tbit = gfIsZero(img) and 1
    e[i shr 3] = e[i shr 3] or byte(uint32(tbit) shl (i and 7))
    w += int(tbit)
  let sCmp = p.synd(g, L, e)
  var check = uint16(w)
  check = check xor uint16(p.t)
  for i in 0 ..< 2 * p.t: check = check or (s[i] xor sCmp[i])
  check -= 1
  check = check shr 15
  wipe(r)
  wipe(g)
  wipe(s)
  (check == 1, e)

proc decaps*(p: McParams, secretKey, ciphertext: openArray[byte]): seq[byte] =
  ## The shared secret. A ciphertext that does not decode gives a pseudo-random
  ## key derived from the secret key's stored string (implicit rejection), not
  ## an error. Raises `McElieceError` for inputs of the wrong length, or for
  ## mceliece6960119 when the ciphertext padding bits are not zero.
  if secretKey.len != p.secretKeyBytes: raise newException(McElieceError, "secret key has the wrong length")
  if ciphertext.len != p.ciphertextBytes: raise newException(McElieceError, "ciphertext has the wrong length")
  if not p.checkCtPadding(ciphertext): raise newException(McElieceError, "ciphertext padding is not zero")
  var d = p.decrypt(secretKey.toOpenArray(40, secretKey.high), ciphertext)
  let sOff = 40 + p.irrBytes + p.condBytes
  let m = byte(if d.ok: 0xFF else: 0x00)
  var preimage = newSeq[byte](1 + p.n div 8 + ciphertext.len)
  preimage[0] = m and 1
  for i in 0 ..< p.n div 8:
    preimage[1 + i] = (not m and secretKey[sOff + i]) or (m and d.e[i])
  for i in 0 ..< ciphertext.len: preimage[1 + p.n div 8 + i] = ciphertext[i]
  result = shake256(preimage, 32)
  wipe(d.e)
  wipe(preimage)
