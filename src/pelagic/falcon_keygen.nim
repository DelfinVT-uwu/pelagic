## Falcon key generation: sampling of the short polynomials f and g, and the
## solution of the NTRU equation f G - g F = q by recursive field norms, with
## multi-precision integers in 31-bit limbs and residues modulo small primes.
##
## Not every step is free of secret-dependent branches: the multi-precision
## loops and the rejection of unsuitable (f, g) depend on secret values.

import std/bitops
import ./falcon_fpr as fp
import ./falcon_fft
import ./falcon_keygen_tables
import ./falcon_modq
import ./keccak

{.push overflowChecks: off, rangeChecks: off.}

const
  mask31 = 0x7FFFFFFF'u32
  maxBlSmall = [1, 1, 2, 2, 4, 7, 14, 27, 53, 106, 209]
  maxBlLarge = [2, 2, 5, 7, 12, 21, 40, 78, 157, 308]
  bitLength: array[11, tuple[avg, std: int]] = [(4, 0), (11, 1), (24, 1), (50, 1),
    (102, 1), (202, 2), (401, 4), (794, 5), (1577, 8), (3138, 13), (6308, 25)]
  depthIntFg = 4

func neg(x: uint32): uint32 {.inline.} = 0'u32 - x
func neg64(x: uint32): uint64 {.inline.} = 0'u64 - uint64(x)

func modpSet(x: int32, p: uint32): uint32 {.inline.} =
  var w = cast[uint32](x)
  w += p and neg(w shr 31)
  w

func modpNorm(x, p: uint32): int32 {.inline.} =
  cast[int32](x - (p and (((x - ((p + 1) shr 1)) shr 31) - 1)))

func modpNinv31(p: uint32): uint32 =
  ## -1 / p mod 2^31.
  var y = 2'u32 - p
  y *= 2'u32 - p * y
  y *= 2'u32 - p * y
  y *= 2'u32 - p * y
  y *= 2'u32 - p * y
  mask31 and neg(y)

func modpR(p: uint32): uint32 {.inline.} = (1'u32 shl 31) - p

func modpAdd(a, b, p: uint32): uint32 {.inline.} =
  var d = a + b - p
  d += p and neg(d shr 31)
  d

func modpSub(a, b, p: uint32): uint32 {.inline.} =
  var d = a - b
  d += p and neg(d shr 31)
  d

func modpMontymul(a, b, p, p0i: uint32): uint32 {.inline.} =
  let z = uint64(a) * uint64(b)
  let w = ((z * uint64(p0i)) and 0x7FFFFFFF'u64) * uint64(p)
  var d = uint32((z + w) shr 31) - p
  d += p and neg(d shr 31)
  d

func modpR2(p, p0i: uint32): uint32 =
  var z = modpR(p)
  z = modpAdd(z, z, p)
  for _ in 0 ..< 5: z = modpMontymul(z, z, p, p0i)
  (z + (p and neg(z and 1))) shr 1

func modpRx(x: int, p, p0i, r2: uint32): uint32 =
  ## 2^(31 x) mod p in Montgomery form.
  var e = uint32(x - 1)
  var r = r2
  result = modpR(p)
  var i = 0
  while (1'u32 shl i) <= e:
    if (e and (1'u32 shl i)) != 0: result = modpMontymul(result, r, p, p0i)
    r = modpMontymul(r, r, p, p0i)
    inc i

func modpDiv(a, b, p, p0i, r: uint32): uint32 =
  ## a / b mod p, Montgomery form, by exponentiation to p - 2.
  let e = p - 2
  var z = r
  for i in countdown(30, 0):
    z = modpMontymul(z, z, p, p0i)
    let z2 = modpMontymul(z, b, p, p0i)
    z = z xor ((z xor z2) and neg((e shr uint32(i)) and 1))
  z = modpMontymul(z, 1, p, p0i)
  modpMontymul(a, z, p, p0i)

func modpMkgm2(gm, igm: var openArray[uint32], logn: int, g0, p, p0i: uint32) =
  ## Powers of a root of unity and of its inverse, in bit-reversed order, for
  ## a transform of length 2^logn.
  let n = 1 shl logn
  let r2 = modpR2(p, p0i)
  var g = modpMontymul(g0, r2, p, p0i)
  for _ in logn ..< 10: g = modpMontymul(g, g, p, p0i)
  let ig = modpDiv(r2, g, p, p0i, modpR(p))
  let k = 10 - logn
  var x1 = modpR(p)
  var x2 = x1
  for u in 0 ..< n:
    let v = int(rev10[u shl k])
    gm[v] = x1
    igm[v] = x2
    x1 = modpMontymul(x1, g, p, p0i)
    x2 = modpMontymul(x2, ig, p, p0i)

func modpNtt2Ext(a: var openArray[uint32], off, stride: int, gm: openArray[uint32],
                 logn: int, p, p0i: uint32) =
  ## Forward transform of n values at a[off + i * stride].
  if logn == 0: return
  let n = 1 shl logn
  var t = n
  var m = 1
  while m < n:
    let ht = t shr 1
    var v1 = 0
    for u in 0 ..< m:
      let s = gm[m + u]
      var r1 = off + v1 * stride
      var r2 = r1 + ht * stride
      for _ in 0 ..< ht:
        let x = a[r1]
        let y = modpMontymul(a[r2], s, p, p0i)
        a[r1] = modpAdd(x, y, p)
        a[r2] = modpSub(x, y, p)
        r1 += stride
        r2 += stride
      v1 += t
    t = ht
    m = m shl 1

func modpIntt2Ext(a: var openArray[uint32], off, stride: int, igm: openArray[uint32],
                  logn: int, p, p0i: uint32) =
  if logn == 0: return
  let n = 1 shl logn
  var t = 1
  var m = n
  while m > 1:
    let hm = m shr 1
    let dt = t shl 1
    var v1 = 0
    for u in 0 ..< hm:
      let s = igm[hm + u]
      var r1 = off + v1 * stride
      var r2 = r1 + t * stride
      for _ in 0 ..< t:
        let x = a[r1]
        let y = a[r2]
        a[r1] = modpAdd(x, y, p)
        a[r2] = modpMontymul(modpSub(x, y, p), s, p, p0i)
        r1 += stride
        r2 += stride
      v1 += dt
    t = dt
    m = hm
  let ni = 1'u32 shl uint32(31 - logn)
  var r = off
  for _ in 0 ..< n:
    a[r] = modpMontymul(a[r], ni, p, p0i)
    r += stride

func modpNtt2(a: var openArray[uint32], gm: openArray[uint32], logn: int, p, p0i: uint32) {.inline.} =
  modpNtt2Ext(a, 0, 1, gm, logn, p, p0i)

func modpIntt2(a: var openArray[uint32], igm: openArray[uint32], logn: int, p, p0i: uint32) {.inline.} =
  modpIntt2Ext(a, 0, 1, igm, logn, p, p0i)

func modpPolyRecRes(f: var openArray[uint32], logn: int, p, p0i, r2: uint32) =
  ## Field norm in the NTT domain: the product of the two values paired by the
  ## automorphism, halving the number of coefficients.
  let hn = 1 shl (logn - 1)
  for u in 0 ..< hn:
    let w0 = f[2 * u]
    let w1 = f[2 * u + 1]
    f[u] = modpMontymul(modpMontymul(w0, w1, p, p0i), r2, p, p0i)

func zintSub(a: var openArray[uint32], aoff: int, b: openArray[uint32], boff, len: int,
             ctl: uint32): uint32 =
  ## a -= b when ctl is 1, and only computes the borrow when ctl is 0.
  var cc = 0'u32
  let m = neg(ctl)
  for u in 0 ..< len:
    var aw = a[aoff + u]
    let w = aw - b[boff + u] - cc
    cc = w shr 31
    aw = aw xor (((w and mask31) xor aw) and m)
    a[aoff + u] = aw
  cc

func zintMulSmall(m: var openArray[uint32], moff, mlen: int, x: uint32): uint32 =
  var cc = 0'u32
  for u in 0 ..< mlen:
    let z = uint64(m[moff + u]) * uint64(x) + uint64(cc)
    m[moff + u] = uint32(z) and mask31
    cc = uint32(z shr 31)
  cc

func zintModSmallUnsigned(d: openArray[uint32], doff, dlen: int, p, p0i, r2: uint32): uint32 =
  var x = 0'u32
  var u = dlen
  while u > 0:
    dec u
    x = modpMontymul(x, r2, p, p0i)
    var w = d[doff + u] - p
    w += p and neg(w shr 31)
    x = modpAdd(x, w, p)
  x

func zintModSmallSigned(d: openArray[uint32], doff, dlen: int, p, p0i, r2, rx: uint32): uint32 =
  if dlen == 0: return 0
  var z = zintModSmallUnsigned(d, doff, dlen, p, p0i, r2)
  z = modpSub(z, rx and neg(d[doff + dlen - 1] shr 30), p)
  z

func zintAddMulSmall(x: var openArray[uint32], xoff: int, y: openArray[uint32], yoff, len: int,
                     s: uint32) =
  ## x += y * s, where x has len + 1 limbs.
  var cc = 0'u32
  for u in 0 ..< len:
    let z = uint64(y[yoff + u]) * uint64(s) + uint64(x[xoff + u]) + uint64(cc)
    x[xoff + u] = uint32(z) and mask31
    cc = uint32(z shr 31)
  x[xoff + len] = cc

func zintNormZero(x: var openArray[uint32], xoff: int, p: openArray[uint32], len: int) =
  ## Brings x from [0, p) to [-p/2, p/2].
  var r = 0'u32
  var bb = 0'u32
  var u = len
  while u > 0:
    dec u
    let wx = x[xoff + u]
    let wp = (p[u] shr 1) or (bb shl 30)
    bb = p[u] and 1
    var cc = wp - wx
    cc = (neg(cc) shr 31) or neg(cc shr 31)
    r = r or (cc and ((r and 1) - 1))
  discard zintSub(x, xoff, p, 0, len, r shr 31)

func zintRebuildCrt(xx: var openArray[uint32], xoff, xlen, xstride, num: int, normalizeSigned: bool) =
  ## Converts residues modulo the first xlen primes into integers, in place.
  var tmp = newSeq[uint32](xlen + 1)
  tmp[0] = primes[0].p
  for u in 1 ..< xlen:
    let p = primes[u].p
    let s = primes[u].s
    let p0i = modpNinv31(p)
    let r2 = modpR2(p, p0i)
    for v in 0 ..< num:
      let x = xoff + v * xstride
      let xp = xx[x + u]
      let xq = zintModSmallUnsigned(xx.toOpenArray(x, x + xlen - 1), 0, u, p, p0i, r2)
      let xr = modpMontymul(s, modpSub(xp, xq, p), p, p0i)
      zintAddMulSmall(xx, x, tmp, 0, u, xr)
    tmp[u] = zintMulSmall(tmp, 0, u, p)
  if normalizeSigned:
    for u in 0 ..< num: zintNormZero(xx, xoff + u * xstride, tmp, xlen)

func zintNegate(a: var openArray[uint32], len: int, ctl: uint32) =
  var cc = ctl
  let m = neg(ctl) shr 1
  for u in 0 ..< len:
    var aw = a[u]
    aw = (aw xor m) + cc
    a[u] = aw and mask31
    cc = aw shr 31

func zintCoReduce(a, b: var openArray[uint32], len: int, xa, xb, ya, yb: int64): uint32 =
  ## (a, b) = (xa a + xb b, ya a + yb b) / 2^31, with the signs of the results
  ## returned in two bits.
  var cca = 0'i64
  var ccb = 0'i64
  for u in 0 ..< len:
    let wa = uint64(a[u])
    let wb = uint64(b[u])
    let za = wa * cast[uint64](xa) + wb * cast[uint64](xb) + cast[uint64](cca)
    let zb = wa * cast[uint64](ya) + wb * cast[uint64](yb) + cast[uint64](ccb)
    if u > 0:
      a[u - 1] = uint32(za) and mask31
      b[u - 1] = uint32(zb) and mask31
    cca = ashr(cast[int64](za), 31)
    ccb = ashr(cast[int64](zb), 31)
  a[len - 1] = uint32(cca and 0xFFFFFFFF'i64)
  b[len - 1] = uint32(ccb and 0xFFFFFFFF'i64)
  let nega = uint32(cast[uint64](cca) shr 63)
  let negb = uint32(cast[uint64](ccb) shr 63)
  zintNegate(a, len, nega)
  zintNegate(b, len, negb)
  nega or (negb shl 1)

func zintFinishMod(a: var openArray[uint32], len: int, m: openArray[uint32], negFlag: uint32) =
  var cc = 0'u32
  for u in 0 ..< len: cc = (a[u] - m[u] - cc) shr 31
  let xm = neg(negFlag) shr 1
  let ym = neg(negFlag or (1'u32 - cc))
  cc = negFlag
  for u in 0 ..< len:
    var aw = a[u]
    let mw = (m[u] xor xm) and ym
    aw = aw - mw - cc
    a[u] = aw and mask31
    cc = aw shr 31

func lo32(x: int64): uint32 {.inline.} = uint32(cast[uint64](x) and 0xFFFFFFFF'u64)

func zintCoReduceMod(a, b: var openArray[uint32], m: openArray[uint32], len: int, m0i: uint32,
                     xa, xb, ya, yb: int64) =
  var cca = 0'i64
  var ccb = 0'i64
  let fa = ((a[0] * lo32(xa) + b[0] * lo32(xb)) * m0i) and mask31
  let fb = ((a[0] * lo32(ya) + b[0] * lo32(yb)) * m0i) and mask31
  for u in 0 ..< len:
    let wa = uint64(a[u])
    let wb = uint64(b[u])
    let za = wa * cast[uint64](xa) + wb * cast[uint64](xb) + uint64(m[u]) * uint64(fa) + cast[uint64](cca)
    let zb = wa * cast[uint64](ya) + wb * cast[uint64](yb) + uint64(m[u]) * uint64(fb) + cast[uint64](ccb)
    if u > 0:
      a[u - 1] = uint32(za) and mask31
      b[u - 1] = uint32(zb) and mask31
    cca = ashr(cast[int64](za), 31)
    ccb = ashr(cast[int64](zb), 31)
  a[len - 1] = lo32(cca)
  b[len - 1] = lo32(ccb)
  zintFinishMod(a, len, m, uint32(cast[uint64](cca) shr 63))
  zintFinishMod(b, len, m, uint32(cast[uint64](ccb) shr 63))

func zintBezout(u0, v0: var openArray[uint32], x, y: openArray[uint32], len: int): bool =
  ## Solves u x - v y = 1 for odd x and y, with 0 <= u <= y and 0 <= v <= x,
  ## by a binary extended GCD that works 31 bits at a time. False when x and y
  ## are not both odd and coprime.
  if len == 0: return false
  var u1 = newSeq[uint32](len)
  var v1 = newSeq[uint32](len)
  var a = newSeq[uint32](len)
  var b = newSeq[uint32](len)
  let x0i = modpNinv31(x[0])
  let y0i = modpNinv31(y[0])
  for i in 0 ..< len:
    a[i] = x[i]
    b[i] = y[i]
    u0[i] = 0
    v0[i] = 0
    u1[i] = y[i]
    v1[i] = x[i]
  u0[0] = 1
  dec v1[0]
  var num = 62 * len + 30
  while num >= 30:
    var c0 = 0xFFFFFFFF'u32
    var c1 = 0xFFFFFFFF'u32
    var a0, a1, b0, b1 = 0'u32
    var j = len
    while j > 0:
      dec j
      let aw = a[j]
      let bw = b[j]
      a0 = a0 xor ((a0 xor aw) and c0)
      a1 = a1 xor ((a1 xor aw) and c1)
      b0 = b0 xor ((b0 xor bw) and c0)
      b1 = b1 xor ((b1 xor bw) and c1)
      c1 = c0
      c0 = c0 and ((((aw or bw) + 0x7FFFFFFF'u32) shr 31) - 1'u32)
    a1 = a1 or (a0 and c1)
    a0 = a0 and not c1
    b1 = b1 or (b0 and c1)
    b0 = b0 and not c1
    var aHi = (uint64(a0) shl 31) + uint64(a1)
    var bHi = (uint64(b0) shl 31) + uint64(b1)
    var aLo = a[0]
    var bLo = b[0]
    var pa = 1'i64
    var pb = 0'i64
    var qa = 0'i64
    var qb = 1'i64
    for i in 0 ..< 31:
      let rz = bHi - aHi
      let rt = uint32((rz xor ((aHi xor bHi) and (aHi xor rz))) shr 63)
      let oa = (aLo shr uint32(i)) and 1
      let ob = (bLo shr uint32(i)) and 1
      let cAB = oa and ob and rt
      let cBA = oa and ob and not rt
      let cA = cAB or (oa xor 1)
      aLo -= bLo and neg(cAB)
      aHi -= bHi and neg64(cAB)
      pa -= qa and (0'i64 - int64(cAB))
      pb -= qb and (0'i64 - int64(cAB))
      bLo -= aLo and neg(cBA)
      bHi -= aHi and neg64(cBA)
      qa -= pa and (0'i64 - int64(cBA))
      qb -= pb and (0'i64 - int64(cBA))
      aLo += aLo and (cA - 1)
      pa += pa and (int64(cA) - 1)
      pb += pb and (int64(cA) - 1)
      aHi = aHi xor ((aHi xor (aHi shr 1)) and neg64(cA))
      bLo += bLo and neg(cA)
      qa += qa and (0'i64 - int64(cA))
      qb += qb and (0'i64 - int64(cA))
      bHi = bHi xor ((bHi xor (bHi shr 1)) and (uint64(cA) - 1))
    let r = zintCoReduce(a, b, len, pa, pb, qa, qb)
    pa -= (pa + pa) and (0'i64 - int64(r and 1))
    pb -= (pb + pb) and (0'i64 - int64(r and 1))
    qa -= (qa + qa) and (0'i64 - int64(r shr 1))
    qb -= (qb + qb) and (0'i64 - int64(r shr 1))
    zintCoReduceMod(u0, u1, y, len, y0i, pa, pb, qa, qb)
    zintCoReduceMod(v0, v1, x, len, x0i, pa, pb, qa, qb)
    num -= 30
  var rc = a[0] xor 1
  for j in 1 ..< len: rc = rc or a[j]
  ((1'u32 - ((rc or neg(rc)) shr 31)) and x[0] and y[0]) == 1


func zintAddScaledMulSmall(x: var openArray[uint32], xoff, xlen: int, y: openArray[uint32],
                           yoff, ylen: int, k: int32, sch, scl: uint32) =
  ## x += k * y * 2^(31 sch + scl), keeping xlen limbs.
  if ylen == 0: return
  let ysign = neg(y[yoff + ylen - 1] shr 30) shr 1
  var tw = 0'u32
  var cc = 0'i32
  for u in int(sch) ..< xlen:
    let v = u - int(sch)
    let wy = if v < ylen: y[yoff + v] else: ysign
    let wys = ((wy shl scl) and mask31) or tw
    tw = wy shr (31'u32 - scl)
    let z = cast[uint64](int64(wys) * int64(k) + int64(x[xoff + u]) + int64(cc))
    x[xoff + u] = uint32(z) and mask31
    cc = cast[int32](uint32(z shr 31))

func zintSubScaled(x: var openArray[uint32], xoff, xlen: int, y: openArray[uint32], yoff, ylen: int,
                   sch, scl: uint32) =
  ## x -= y * 2^(31 sch + scl), keeping xlen limbs.
  if ylen == 0: return
  let ysign = neg(y[yoff + ylen - 1] shr 30) shr 1
  var tw = 0'u32
  var cc = 0'u32
  for u in int(sch) ..< xlen:
    let v = u - int(sch)
    let wy = if v < ylen: y[yoff + v] else: ysign
    let wys = ((wy shl scl) and mask31) or tw
    tw = wy shr (31'u32 - scl)
    let w = x[xoff + u] - wys - cc
    x[xoff + u] = w and mask31
    cc = w shr 31

func zintOneToPlain(x: uint32): int32 {.inline.} =
  var w = x
  w = w or ((w and 0x40000000'u32) shl 1)
  cast[int32](w)

func polyBigToFp(f: openArray[uint32], foff, flen, fstride, logn: int): seq[Fpr] =
  ## Converts n multi-precision integers to floating point, most significant
  ## limbs weighing most.
  let n = 1 shl logn
  result = newSeq[Fpr](n)
  if flen == 0: return
  for u in 0 ..< n:
    let base = foff + u * fstride
    let negm = neg(f[base + flen - 1] shr 30)
    let xm = negm shr 1
    var cc = negm and 1
    var x = fp.zero
    var fsc = fp.one
    for v in 0 ..< flen:
      var w = (f[base + v] xor xm) + cc
      cc = w shr 31
      w = w and mask31
      w -= (w shl 1) and negm
      x = fp.add(x, fp.mul(fp.fromInt(int64(cast[int32](w))), fsc))
      fsc = fp.mul(fsc, fp.ptwo31)
    result[u] = x

func polyBigToSmall(d: var seq[int8], s: openArray[uint32], soff, lim, logn: int): bool =
  for u in 0 ..< 1 shl logn:
    let z = zintOneToPlain(s[soff + u])
    if z < -int32(lim) or z > int32(lim): return false
    d[u] = int8(z)
  true

func polySubScaled(F: var openArray[uint32], fbase, flenF, fstrideF: int, f: openArray[uint32],
                   foff, flen, fstride: int, k: openArray[int32], sch, scl: uint32, logn: int) =
  let n = 1 shl logn
  for u in 0 ..< n:
    var kf = -k[u]
    var x = fbase + u * fstrideF
    var y = foff
    for v in 0 ..< n:
      zintAddScaledMulSmall(F, x, flenF, f, y, flen, kf, sch, scl)
      if u + v == n - 1:
        x = fbase
        kf = -kf
      else:
        x += fstrideF
      y += fstride

func polySubScaledNtt(F: var openArray[uint32], fbase, flenF, fstrideF: int, f: openArray[uint32],
                      foff, flen, fstride: int, k: openArray[int32], sch, scl: uint32, logn: int) =
  ## The same subtraction, with the products computed modulo small primes and
  ## rebuilt by CRT.
  let n = 1 shl logn
  let tlen = flen + 1
  var gm = newSeq[uint32](n)
  var igm = newSeq[uint32](n)
  var fk = newSeq[uint32](n * tlen)
  var t1 = newSeq[uint32](n)
  for u in 0 ..< tlen:
    let p = primes[u].p
    let p0i = modpNinv31(p)
    let r2 = modpR2(p, p0i)
    let rx = modpRx(flen, p, p0i, r2)
    modpMkgm2(gm, igm, logn, primes[u].g, p, p0i)
    for v in 0 ..< n: t1[v] = modpSet(k[v], p)
    modpNtt2(t1, gm, logn, p, p0i)
    for v in 0 ..< n:
      fk[v * tlen + u] = zintModSmallSigned(f, foff + v * fstride, flen, p, p0i, r2, rx)
    modpNtt2Ext(fk, u, tlen, gm, logn, p, p0i)
    for v in 0 ..< n:
      fk[v * tlen + u] = modpMontymul(modpMontymul(t1[v], fk[v * tlen + u], p, p0i), r2, p, p0i)
    modpIntt2Ext(fk, u, tlen, igm, logn, p, p0i)
  zintRebuildCrt(fk, 0, tlen, tlen, n, true)
  for u in 0 ..< n:
    zintSubScaled(F, fbase + u * fstrideF, flenF, fk, u * tlen, tlen, sch, scl)

func makeFgStep(data: seq[uint32], logn, depth: int, inNtt, outNtt: bool): seq[uint32] =
  ## One step of the tower of fields: from (f, g) of degree n to the field
  ## norms (f', g') of degree n/2, with slen limbs growing to tlen.
  let n = 1 shl logn
  let hn = n shr 1
  let slen = maxBlSmall[depth]
  let tlen = maxBlSmall[depth + 1]
  var fs = data[0 ..< n * slen]
  var gs = data[n * slen ..< 2 * n * slen]
  var fd = newSeq[uint32](hn * tlen)
  var gd = newSeq[uint32](hn * tlen)
  var gm = newSeq[uint32](n)
  var igm = newSeq[uint32](n)
  var t1 = newSeq[uint32](n)
  for u in 0 ..< slen:
    let p = primes[u].p
    let p0i = modpNinv31(p)
    let r2 = modpR2(p, p0i)
    modpMkgm2(gm, igm, logn, primes[u].g, p, p0i)
    for v in 0 ..< n: t1[v] = fs[v * slen + u]
    if not inNtt: modpNtt2(t1, gm, logn, p, p0i)
    for v in 0 ..< hn:
      fd[v * tlen + u] = modpMontymul(modpMontymul(t1[2 * v], t1[2 * v + 1], p, p0i), r2, p, p0i)
    if inNtt: modpIntt2Ext(fs, u, slen, igm, logn, p, p0i)
    for v in 0 ..< n: t1[v] = gs[v * slen + u]
    if not inNtt: modpNtt2(t1, gm, logn, p, p0i)
    for v in 0 ..< hn:
      gd[v * tlen + u] = modpMontymul(modpMontymul(t1[2 * v], t1[2 * v + 1], p, p0i), r2, p, p0i)
    if inNtt: modpIntt2Ext(gs, u, slen, igm, logn, p, p0i)
    if not outNtt:
      modpIntt2Ext(fd, u, tlen, igm, logn - 1, p, p0i)
      modpIntt2Ext(gd, u, tlen, igm, logn - 1, p, p0i)
  zintRebuildCrt(fs, 0, slen, slen, n, true)
  zintRebuildCrt(gs, 0, slen, slen, n, true)
  for u in slen ..< tlen:
    let p = primes[u].p
    let p0i = modpNinv31(p)
    let r2 = modpR2(p, p0i)
    let rx = modpRx(slen, p, p0i, r2)
    modpMkgm2(gm, igm, logn, primes[u].g, p, p0i)
    for v in 0 ..< n: t1[v] = zintModSmallSigned(fs, v * slen, slen, p, p0i, r2, rx)
    modpNtt2(t1, gm, logn, p, p0i)
    for v in 0 ..< hn:
      fd[v * tlen + u] = modpMontymul(modpMontymul(t1[2 * v], t1[2 * v + 1], p, p0i), r2, p, p0i)
    for v in 0 ..< n: t1[v] = zintModSmallSigned(gs, v * slen, slen, p, p0i, r2, rx)
    modpNtt2(t1, gm, logn, p, p0i)
    for v in 0 ..< hn:
      gd[v * tlen + u] = modpMontymul(modpMontymul(t1[2 * v], t1[2 * v + 1], p, p0i), r2, p, p0i)
    if not outNtt:
      modpIntt2Ext(fd, u, tlen, igm, logn - 1, p, p0i)
      modpIntt2Ext(gd, u, tlen, igm, logn - 1, p, p0i)
  fd & gd

func makeFg(f, g: seq[int8], logn, depth: int, outNtt: bool): seq[uint32] =
  ## (f, g) taken down `depth` levels of the tower; f then g, each as
  ## 2^(logn - depth) coefficients of maxBlSmall[depth] limbs.
  let n = 1 shl logn
  let p0 = primes[0].p
  result = newSeq[uint32](2 * n)
  for u in 0 ..< n:
    result[u] = modpSet(int32(f[u]), p0)
    result[n + u] = modpSet(int32(g[u]), p0)
  if depth == 0 and outNtt:
    let p0i = modpNinv31(p0)
    var gm = newSeq[uint32](n)
    var igm = newSeq[uint32](n)
    modpMkgm2(gm, igm, logn, primes[0].g, p0, p0i)
    var ft = result[0 ..< n]
    var gt = result[n ..< 2 * n]
    modpNtt2(ft, gm, logn, p0, p0i)
    modpNtt2(gt, gm, logn, p0, p0i)
    return ft & gt
  if depth == 0: return
  if depth == 1: return makeFgStep(result, logn, 0, false, outNtt)
  result = makeFgStep(result, logn, 0, false, true)
  for d in 1 ..< depth - 1:
    result = makeFgStep(result, logn - d, d, true, true)
  result = makeFgStep(result, logn - depth + 1, depth - 1, true, outNtt)

func solveNtruDeepest(logn: int, f, g: seq[int8]): seq[uint32] =
  ## F and G at the bottom of the tower, where they are plain integers found
  ## with a binary GCD; empty when f and g are not coprime there.
  let len = maxBlSmall[logn]
  var fg = makeFg(f, g, logn, logn, false)
  zintRebuildCrt(fg, 0, len, len, 2, false)
  var bigF = newSeq[uint32](len)
  var bigG = newSeq[uint32](len)
  if not zintBezout(bigG, bigF, fg[0 ..< len], fg[len ..< 2 * len], len): return
  if zintMulSmall(bigF, 0, len, 12289) != 0 or zintMulSmall(bigG, 0, len, 12289) != 0: return
  bigF & bigG

func solveNtruIntermediate(logn0: int, f, g: seq[int8], depth: int, fdgd: seq[uint32]): seq[uint32] =
  ## Lifts a solution (F, G) of the NTRU equation from degree n/2 to degree n
  ## and reduces it against (f, g) by Babai's rounding, repeatedly, so that
  ## the coefficients stay small. Empty on failure.
  let logn = logn0 - depth
  let n = 1 shl logn
  let hn = n shr 1
  let slen = maxBlSmall[depth]
  let dlen = maxBlSmall[depth + 1]
  let llen = maxBlLarge[depth]
  let gOff = n * llen           # G starts here in `bigFg`
  let gtOff = n * slen          # g starts here in `fgt`
  var fgt = makeFg(f, g, logn0, depth, true)
  var bigFg = newSeq[uint32](2 * n * llen)
  for u in 0 ..< llen:
    let p = primes[u].p
    let p0i = modpNinv31(p)
    let r2 = modpR2(p, p0i)
    let rx = modpRx(dlen, p, p0i, r2)
    for v in 0 ..< hn:
      bigFg[v * llen + u] = zintModSmallSigned(fdgd, v * dlen, dlen, p, p0i, r2, rx)
      bigFg[gOff + v * llen + u] = zintModSmallSigned(fdgd, (hn + v) * dlen, dlen, p, p0i, r2, rx)
  var gm = newSeq[uint32](n)
  var igm = newSeq[uint32](n)
  var fx = newSeq[uint32](n)
  var gx = newSeq[uint32](n)
  var fpoly = newSeq[uint32](hn)
  var gpoly = newSeq[uint32](hn)
  for u in 0 ..< llen:
    let p = primes[u].p
    let p0i = modpNinv31(p)
    let r2 = modpR2(p, p0i)
    if u == slen:
      zintRebuildCrt(fgt, 0, slen, slen, n, true)
      zintRebuildCrt(fgt, gtOff, slen, slen, n, true)
    modpMkgm2(gm, igm, logn, primes[u].g, p, p0i)
    if u < slen:
      for v in 0 ..< n:
        fx[v] = fgt[v * slen + u]
        gx[v] = fgt[gtOff + v * slen + u]
      modpIntt2Ext(fgt, u, slen, igm, logn, p, p0i)
      modpIntt2Ext(fgt, gtOff + u, slen, igm, logn, p, p0i)
    else:
      let rx = modpRx(slen, p, p0i, r2)
      for v in 0 ..< n:
        fx[v] = zintModSmallSigned(fgt, v * slen, slen, p, p0i, r2, rx)
        gx[v] = zintModSmallSigned(fgt, gtOff + v * slen, slen, p, p0i, r2, rx)
      modpNtt2(fx, gm, logn, p, p0i)
      modpNtt2(gx, gm, logn, p, p0i)
    for v in 0 ..< hn:
      fpoly[v] = bigFg[v * llen + u]
      gpoly[v] = bigFg[gOff + v * llen + u]
    modpNtt2(fpoly, gm, logn - 1, p, p0i)
    modpNtt2(gpoly, gm, logn - 1, p, p0i)
    for v in 0 ..< hn:
      let ftA = fx[2 * v]
      let ftB = fx[2 * v + 1]
      let gtA = gx[2 * v]
      let gtB = gx[2 * v + 1]
      let mFp = modpMontymul(fpoly[v], r2, p, p0i)
      let mGp = modpMontymul(gpoly[v], r2, p, p0i)
      let x = 2 * v * llen + u
      bigFg[x] = modpMontymul(gtB, mFp, p, p0i)
      bigFg[x + llen] = modpMontymul(gtA, mFp, p, p0i)
      bigFg[gOff + x] = modpMontymul(ftB, mGp, p, p0i)
      bigFg[gOff + x + llen] = modpMontymul(ftA, mGp, p, p0i)
    modpIntt2Ext(bigFg, u, llen, igm, logn, p, p0i)
    modpIntt2Ext(bigFg, gOff + u, llen, igm, logn, p, p0i)
  zintRebuildCrt(bigFg, 0, llen, llen, n, true)
  zintRebuildCrt(bigFg, gOff, llen, llen, n, true)

  var rlen = min(slen, 10)
  var rt3 = polyBigToFp(fgt, slen - rlen, rlen, slen, logn)
  var rt4 = polyBigToFp(fgt, gtOff + slen - rlen, rlen, slen, logn)
  let scaleFg = 31 * (slen - rlen)
  let minblFg = bitLength[depth].avg - 6 * bitLength[depth].std
  let maxblFg = bitLength[depth].avg + 6 * bitLength[depth].std
  fft(rt3, logn)
  fft(rt4, logn)
  var rt5 = newSeq[Fpr](n)
  polyInvNorm2Fft(rt5, rt3, rt4, logn)
  polyAdjFft(rt3, logn)
  polyAdjFft(rt4, logn)
  var fgLen = llen
  var maxblFgBig = 31 * llen
  var scaleK = maxblFgBig - minblFg
  var k = newSeq[int32](n)
  while true:
    rlen = min(fgLen, 10)
    let scaleFgBig = 31 * (fgLen - rlen)
    var rt1 = polyBigToFp(bigFg, fgLen - rlen, rlen, llen, logn)
    var rt2 = polyBigToFp(bigFg, gOff + fgLen - rlen, rlen, llen, logn)
    fft(rt1, logn)
    fft(rt2, logn)
    polyMulFft(rt1, rt3, logn)
    polyMulFft(rt2, rt4, logn)
    polyAdd(rt2, rt1, logn)
    polyMulAutoAdjFft(rt2, rt5, logn)
    ifft(rt2, logn)
    var dc = scaleK - scaleFgBig + scaleFg
    var pt: Fpr
    if dc < 0:
      dc = -dc
      pt = fp.two
    else:
      pt = fp.onehalf
    var pdc = fp.one
    while dc != 0:
      if (dc and 1) != 0: pdc = fp.mul(pdc, pt)
      dc = dc shr 1
      pt = fp.sqr(pt)
    for u in 0 ..< n:
      let xv = fp.mul(rt2[u], pdc)
      if not fp.lt(fp.mtwo31m1, xv) or not fp.lt(xv, fp.ptwo31m1): return @[]
      k[u] = int32(fp.rint(xv))
    let sch = uint32(scaleK div 31)
    let scl = uint32(scaleK mod 31)
    if depth <= depthIntFg:
      polySubScaledNtt(bigFg, 0, fgLen, llen, fgt, 0, slen, slen, k, sch, scl, logn)
      polySubScaledNtt(bigFg, gOff, fgLen, llen, fgt, gtOff, slen, slen, k, sch, scl, logn)
    else:
      polySubScaled(bigFg, 0, fgLen, llen, fgt, 0, slen, slen, k, sch, scl, logn)
      polySubScaled(bigFg, gOff, fgLen, llen, fgt, gtOff, slen, slen, k, sch, scl, logn)
    let newMaxblFg = scaleK + maxblFg + 10
    if newMaxblFg < maxblFgBig:
      maxblFgBig = newMaxblFg
      if fgLen * 31 >= maxblFgBig + 31: dec fgLen
    if scaleK <= 0: break
    scaleK -= 25
    if scaleK < 0: scaleK = 0
  if fgLen < slen:
    for u in 0 ..< n:
      for base in [u * llen, gOff + u * llen]:
        let sw = neg(bigFg[base + fgLen - 1] shr 30) shr 1
        for v in fgLen ..< slen: bigFg[base + v] = sw
  result = newSeq[uint32](2 * n * slen)
  for u in 0 ..< 2 * n:
    for v in 0 ..< slen: result[u * slen + v] = bigFg[u * llen + v]

func solveNtruBinaryDepth1(logn0: int, f, g: seq[int8], fdgd: seq[uint32]): seq[uint32] =
  ## The step from degree n/2 at depth 1 down to depth 0, rounding with
  ## floating-point FFTs only. Empty on failure.
  let nTop = 1 shl logn0
  let logn = logn0 - 1
  let n = 1 shl logn
  let hn = n shr 1
  let slen = maxBlSmall[1]
  let dlen = maxBlSmall[2]
  let llen = maxBlLarge[1]
  let gOff = n * llen
  var bigFg = newSeq[uint32](2 * n * llen)
  for u in 0 ..< llen:
    let p = primes[u].p
    let p0i = modpNinv31(p)
    let r2 = modpR2(p, p0i)
    let rx = modpRx(dlen, p, p0i, r2)
    for v in 0 ..< hn:
      bigFg[v * llen + u] = zintModSmallSigned(fdgd, v * dlen, dlen, p, p0i, r2, rx)
      bigFg[gOff + v * llen + u] = zintModSmallSigned(fdgd, (hn + v) * dlen, dlen, p, p0i, r2, rx)
  var fgSmall = newSeq[uint32](2 * n * slen)
  var gm = newSeq[uint32](nTop)
  var igm = newSeq[uint32](nTop)
  var fx = newSeq[uint32](nTop)
  var gx = newSeq[uint32](nTop)
  var fpoly = newSeq[uint32](hn)
  var gpoly = newSeq[uint32](hn)
  for u in 0 ..< llen:
    let p = primes[u].p
    let p0i = modpNinv31(p)
    let r2 = modpR2(p, p0i)
    modpMkgm2(gm, igm, logn0, primes[u].g, p, p0i)
    for v in 0 ..< nTop:
      fx[v] = modpSet(int32(f[v]), p)
      gx[v] = modpSet(int32(g[v]), p)
    modpNtt2(fx, gm, logn0, p, p0i)
    modpNtt2(gx, gm, logn0, p, p0i)
    for e in countdown(logn0, logn + 1):
      modpPolyRecRes(fx, e, p, p0i, r2)
      modpPolyRecRes(gx, e, p, p0i, r2)
    for v in 0 ..< hn:
      fpoly[v] = bigFg[v * llen + u]
      gpoly[v] = bigFg[gOff + v * llen + u]
    modpNtt2(fpoly, gm, logn - 1, p, p0i)
    modpNtt2(gpoly, gm, logn - 1, p, p0i)
    for v in 0 ..< hn:
      let ftA = fx[2 * v]
      let ftB = fx[2 * v + 1]
      let gtA = gx[2 * v]
      let gtB = gx[2 * v + 1]
      let mFp = modpMontymul(fpoly[v], r2, p, p0i)
      let mGp = modpMontymul(gpoly[v], r2, p, p0i)
      let x = 2 * v * llen + u
      bigFg[x] = modpMontymul(gtB, mFp, p, p0i)
      bigFg[x + llen] = modpMontymul(gtA, mFp, p, p0i)
      bigFg[gOff + x] = modpMontymul(ftB, mGp, p, p0i)
      bigFg[gOff + x + llen] = modpMontymul(ftA, mGp, p, p0i)
    modpIntt2Ext(bigFg, u, llen, igm, logn, p, p0i)
    modpIntt2Ext(bigFg, gOff + u, llen, igm, logn, p, p0i)
    if u < slen:
      modpIntt2(fx, igm, logn, p, p0i)
      modpIntt2(gx, igm, logn, p, p0i)
      for v in 0 ..< n:
        fgSmall[v * slen + u] = fx[v]
        fgSmall[n * slen + v * slen + u] = gx[v]
  zintRebuildCrt(bigFg, 0, llen, llen, 2 * n, true)
  zintRebuildCrt(fgSmall, 0, slen, slen, 2 * n, true)
  var rt1 = polyBigToFp(bigFg, 0, llen, llen, logn)
  var rt2 = polyBigToFp(bigFg, gOff, llen, llen, logn)
  var rt3 = polyBigToFp(fgSmall, 0, slen, slen, logn)
  var rt4 = polyBigToFp(fgSmall, n * slen, slen, slen, logn)
  fft(rt1, logn)
  fft(rt2, logn)
  fft(rt3, logn)
  fft(rt4, logn)
  var rt5 = newSeq[Fpr](n)
  var rt6 = newSeq[Fpr](n)
  polyAddMulAdjFft(rt5, rt1, rt2, rt3, rt4, logn)
  polyInvNorm2Fft(rt6, rt3, rt4, logn)
  polyMulAutoAdjFft(rt5, rt6, logn)
  ifft(rt5, logn)
  for u in 0 ..< n:
    let z = rt5[u]
    if not fp.lt(z, fp.ptwo63m1) or not fp.lt(fp.mtwo63m1, z): return @[]
    rt5[u] = fp.fromInt(fp.rint(z))
  fft(rt5, logn)
  polyMulFft(rt3, rt5, logn)
  polyMulFft(rt4, rt5, logn)
  polySub(rt1, rt3, logn)
  polySub(rt2, rt4, logn)
  ifft(rt1, logn)
  ifft(rt2, logn)
  result = newSeq[uint32](2 * n)
  for u in 0 ..< n:
    result[u] = uint32(cast[uint64](fp.rint(rt1[u])) and 0xFFFFFFFF'u64)
    result[n + u] = uint32(cast[uint64](fp.rint(rt2[u])) and 0xFFFFFFFF'u64)

func solveNtruBinaryDepth0(logn: int, f, g: seq[int8], fg1: seq[uint32]): seq[uint32] =
  ## The last step, entirely modulo the first prime: depth 1 to the full
  ## degree, with a final reduction of F and G against f and g.
  let n = 1 shl logn
  let hn = n shr 1
  let p = primes[0].p
  let p0i = modpNinv31(p)
  let r2 = modpR2(p, p0i)
  var gm = newSeq[uint32](n)
  var igm = newSeq[uint32](n)
  modpMkgm2(gm, igm, logn, primes[0].g, p, p0i)
  var fp1 = newSeq[uint32](hn)
  var gp1 = newSeq[uint32](hn)
  for u in 0 ..< hn:
    fp1[u] = modpSet(zintOneToPlain(fg1[u]), p)
    gp1[u] = modpSet(zintOneToPlain(fg1[hn + u]), p)
  modpNtt2(fp1, gm, logn - 1, p, p0i)
  modpNtt2(gp1, gm, logn - 1, p, p0i)
  var ft = newSeq[uint32](n)
  var gt = newSeq[uint32](n)
  for u in 0 ..< n:
    ft[u] = modpSet(int32(f[u]), p)
    gt[u] = modpSet(int32(g[u]), p)
  modpNtt2(ft, gm, logn, p, p0i)
  modpNtt2(gt, gm, logn, p, p0i)
  for u in countup(0, n - 1, 2):
    let ftA = ft[u]
    let ftB = ft[u + 1]
    let gtA = gt[u]
    let gtB = gt[u + 1]
    let mFp = modpMontymul(fp1[u shr 1], r2, p, p0i)
    let mGp = modpMontymul(gp1[u shr 1], r2, p, p0i)
    ft[u] = modpMontymul(gtB, mFp, p, p0i)
    ft[u + 1] = modpMontymul(gtA, mFp, p, p0i)
    gt[u] = modpMontymul(ftB, mGp, p, p0i)
    gt[u + 1] = modpMontymul(ftA, mGp, p, p0i)
  modpIntt2(ft, igm, logn, p, p0i)
  modpIntt2(gt, igm, logn, p, p0i)
  var bigF = ft
  var bigG = gt
  var t1 = newSeq[uint32](n)
  var t2 = newSeq[uint32](n)
  var t3 = newSeq[uint32](n)
  var t4 = newSeq[uint32](n)
  var t5 = newSeq[uint32](n)
  modpMkgm2(t1, t2, logn, primes[0].g, p, p0i)
  modpNtt2(bigF, t1, logn, p, p0i)
  modpNtt2(bigG, t1, logn, p, p0i)
  t4[0] = modpSet(int32(f[0]), p)
  t5[0] = t4[0]
  for u in 1 ..< n:
    t4[u] = modpSet(int32(f[u]), p)
    t5[n - u] = modpSet(-int32(f[u]), p)
  modpNtt2(t4, t1, logn, p, p0i)
  modpNtt2(t5, t1, logn, p, p0i)
  for u in 0 ..< n:
    let w = modpMontymul(t5[u], r2, p, p0i)
    t2[u] = modpMontymul(w, bigF[u], p, p0i)
    t3[u] = modpMontymul(w, t4[u], p, p0i)
  t4[0] = modpSet(int32(g[0]), p)
  t5[0] = t4[0]
  for u in 1 ..< n:
    t4[u] = modpSet(int32(g[u]), p)
    t5[n - u] = modpSet(-int32(g[u]), p)
  modpNtt2(t4, t1, logn, p, p0i)
  modpNtt2(t5, t1, logn, p, p0i)
  for u in 0 ..< n:
    let w = modpMontymul(t5[u], r2, p, p0i)
    t2[u] = modpAdd(t2[u], modpMontymul(w, bigG[u], p, p0i), p)
    t3[u] = modpAdd(t3[u], modpMontymul(w, t4[u], p, p0i), p)
  modpMkgm2(t1, t4, logn, primes[0].g, p, p0i)
  modpIntt2(t2, t4, logn, p, p0i)
  modpIntt2(t3, t4, logn, p, p0i)
  var num = newSeq[int32](n)
  var den = newSeq[int32](n)
  for u in 0 ..< n:
    num[u] = modpNorm(t2[u], p)
    den[u] = modpNorm(t3[u], p)
  var rtDen = newSeq[Fpr](n)
  for u in 0 ..< n: rtDen[u] = fp.fromInt(int64(den[u]))
  fft(rtDen, logn)
  var rtNum = newSeq[Fpr](n)
  for u in 0 ..< n: rtNum[u] = fp.fromInt(int64(num[u]))
  fft(rtNum, logn)
  polyDivAutoAdjFft(rtNum, rtDen[0 ..< hn], logn)
  ifft(rtNum, logn)
  for u in 0 ..< n:
    t1[u] = modpSet(cast[int32](uint32(cast[uint64](fp.rint(rtNum[u])) and 0xFFFFFFFF'u64)), p)
  modpMkgm2(t2, t3, logn, primes[0].g, p, p0i)
  for u in 0 ..< n:
    t4[u] = modpSet(int32(f[u]), p)
    t5[u] = modpSet(int32(g[u]), p)
  modpNtt2(t1, t2, logn, p, p0i)
  modpNtt2(t4, t2, logn, p, p0i)
  modpNtt2(t5, t2, logn, p, p0i)
  for u in 0 ..< n:
    let kw = modpMontymul(t1[u], r2, p, p0i)
    bigF[u] = modpSub(bigF[u], modpMontymul(kw, t4[u], p, p0i), p)
    bigG[u] = modpSub(bigG[u], modpMontymul(kw, t5[u], p, p0i), p)
  modpIntt2(bigF, t3, logn, p, p0i)
  modpIntt2(bigG, t3, logn, p, p0i)
  result = newSeq[uint32](2 * n)
  for u in 0 ..< n:
    result[u] = cast[uint32](modpNorm(bigF[u], p))
    result[n + u] = cast[uint32](modpNorm(bigG[u], p))

func solveNtru*(logn: int, f, g: seq[int8], lim: int): tuple[ok: bool, bigF, bigG: seq[int8]] =
  ## F and G with f G - g F = q and coefficients within +-lim; ok is false
  ## when the pair (f, g) has no suitable solution.
  let n = 1 shl logn
  var cur = solveNtruDeepest(logn, f, g)
  if cur.len == 0: return
  let lowest = if logn <= 2: 0 else: 2
  for depth in countdown(logn - 1, lowest):
    cur = solveNtruIntermediate(logn, f, g, depth, cur)
    if cur.len == 0: return
  if logn > 2:
    cur = solveNtruBinaryDepth1(logn, f, g, cur)
    if cur.len == 0: return
    cur = solveNtruBinaryDepth0(logn, f, g, cur)
  var bigF = newSeq[int8](n)
  var bigG = newSeq[int8](n)
  if not polyBigToSmall(bigF, cur, 0, lim, logn) or not polyBigToSmall(bigG, cur, n, lim, logn): return
  let p = primes[0].p
  let p0i = modpNinv31(p)
  var gm = newSeq[uint32](n)
  var igm = newSeq[uint32](n)
  modpMkgm2(gm, igm, logn, primes[0].g, p, p0i)
  var gt = newSeq[uint32](n)
  var ft = newSeq[uint32](n)
  var gs = newSeq[uint32](n)
  var ftBig = newSeq[uint32](n)
  for u in 0 ..< n:
    gt[u] = modpSet(int32(bigG[u]), p)
    ft[u] = modpSet(int32(f[u]), p)
    gs[u] = modpSet(int32(g[u]), p)
    ftBig[u] = modpSet(int32(bigF[u]), p)
  modpNtt2(ft, gm, logn, p, p0i)
  modpNtt2(gs, gm, logn, p, p0i)
  modpNtt2(ftBig, gm, logn, p, p0i)
  modpNtt2(gt, gm, logn, p, p0i)
  let r = modpMontymul(12289, 1, p, p0i)
  for u in 0 ..< n:
    let z = modpSub(modpMontymul(ft[u], gt[u], p, p0i), modpMontymul(gs[u], ftBig[u], p, p0i), p)
    if z != r: return
  (true, bigF, bigG)

const gauss1024 = [1283868770400643928'u64, 6416574995475331444'u64, 4078260278032692663'u64,
  2353523259288686585'u64, 1227179971273316331'u64, 575931623374121527'u64,
  242543240509105209'u64, 91437049221049666'u64, 30799446349977173'u64,
  9255276791179340'u64, 2478152334826140'u64, 590642893610164'u64,
  125206034929641'u64, 23590435911403'u64, 3948334035941'u64, 586753615614'u64,
  77391054539'u64, 9056793210'u64, 940121950'u64, 86539696'u64, 7062824'u64,
  510971'u64, 32764'u64, 1862'u64, 94'u64, 4'u64, 0'u64]

func rngU64(rng: var Sponge): uint64 =
  var tmp: array[8, byte]
  rng.squeeze(tmp)
  for k in 0 ..< 8: result = result or (uint64(tmp[k]) shl (8 * k))

func mkgauss(rng: var Sponge, logn: int): int =
  ## One coefficient: a sum of 2^(10 - logn) samples of the discrete Gaussian
  ## of standard deviation 1.17 sqrt(q / 2048) by inversion of its cumulative
  ## table, without branches on the sample.
  for _ in 0 ..< 1 shl (10 - logn):
    var r = rng.rngU64()
    let negative = uint32(r shr 63)
    r = r and not (1'u64 shl 63)
    var f = uint32((r - gauss1024[0]) shr 63)
    var v = 0'u32
    r = rng.rngU64()
    r = r and not (1'u64 shl 63)
    for k in 1 ..< gauss1024.len:
      let t = uint32((r - gauss1024[k]) shr 63) xor 1
      v = v or (uint32(k) and neg(t and (f xor 1)))
      f = f or t
    v = (v xor neg(negative)) + negative
    result += int(cast[int32](v))

func polySmallMkgauss(rng: var Sponge, logn: int): seq[int8] =
  ## Coefficients in -127 .. 127 whose sum is odd, so that the NTRU equation
  ## can be solved.
  let n = 1 shl logn
  result = newSeq[int8](n)
  var mod2 = 0
  for u in 0 ..< n:
    var s: int
    while true:
      s = mkgauss(rng, logn)
      if s < -127 or s > 127: continue
      if u == n - 1:
        if (mod2 xor (s and 1)) == 0: continue
      else:
        mod2 = mod2 xor (s and 1)
      break
    result[u] = int8(s)

func polySmallSqnorm(f: seq[int8]): uint32 =
  var s = 0'u32
  var ng = 0'u32
  for v in f:
    let z = int32(v)
    s += uint32(z * z)
    ng = ng or s
  s or neg(ng shr 31)

func shortEnough*(f, g: seq[int8]): bool =
  ## The squared norm of (f, g) must stay below 1.17^2 q = 16823.
  let normf = polySmallSqnorm(f)
  let normg = polySmallSqnorm(g)
  let norm = (normf + normg) or neg((normf or normg) shr 31)
  norm < 16823

func computePublic(f, g: seq[int8], logn: int): seq[uint32] =
  ## h = g / f modulo q and x^n + 1; empty when f is not invertible.
  let n = 1 shl logn
  var fq = newSeq[uint32](n)
  var gq = newSeq[uint32](n)
  for u in 0 ..< n:
    fq[u] = uint32(int32(f[u]) + int32(q)) mod q
    gq[u] = uint32(int32(g[u]) + int32(q)) mod q
  var hf = toNtt(fq, logn)
  var hg = toNtt(gq, logn)
  for u in 0 ..< n:
    if hf[u] == 0: return @[]
    hg[u] = hg[u] * inverse(hf[u]) mod q
  fromNtt(hg, logn)

func maxFgBitsFor(logn: int): int =
  const t = [0, 8, 8, 8, 8, 8, 7, 7, 6, 6, 5]
  t[logn]

proc generateKey*(rng: var Sponge, logn: int): tuple[f, g, bigF, bigG: seq[int8], h: seq[uint32]] =
  ## Draws (f, g) until the pair is short enough, invertible and has an NTRU
  ## solution (F, G) with small coefficients, and returns them with the public
  ## key h = g / f.
  let n = 1 shl logn
  while true:
    let f = polySmallMkgauss(rng, logn)
    let g = polySmallMkgauss(rng, logn)
    var lim = 1 shl (maxFgBitsFor(logn) - 1)
    var tooBig = false
    for u in 0 ..< n:
      if f[u] >= lim or f[u] <= -lim or g[u] >= lim or g[u] <= -lim:
        tooBig = true
        break
    if tooBig: continue
    if not shortEnough(f, g): continue
    var rt1 = newSeq[Fpr](n)
    var rt2 = newSeq[Fpr](n)
    for u in 0 ..< n:
      rt1[u] = fp.fromInt(int64(f[u]))
      rt2[u] = fp.fromInt(int64(g[u]))
    fft(rt1, logn)
    fft(rt2, logn)
    var rt3 = newSeq[Fpr](n)
    polyInvNorm2Fft(rt3, rt1, rt2, logn)
    polyAdjFft(rt1, logn)
    polyAdjFft(rt2, logn)
    polyMulConst(rt1, fp.fprQ, logn)
    polyMulConst(rt2, fp.fprQ, logn)
    polyMulAutoAdjFft(rt1, rt3, logn)
    polyMulAutoAdjFft(rt2, rt3, logn)
    ifft(rt1, logn)
    ifft(rt2, logn)
    var bnorm = fp.zero
    for u in 0 ..< n:
      bnorm = fp.add(bnorm, fp.sqr(rt1[u]))
      bnorm = fp.add(bnorm, fp.sqr(rt2[u]))
    if not fp.lt(bnorm, fp.bnormMax): continue
    let h = computePublic(f, g, logn)
    if h.len == 0: continue
    lim = (1 shl (8 - 1)) - 1
    let sol = solveNtru(logn, f, g, lim)
    if not sol.ok: continue
    return (f, g, sol.bigF, sol.bigG, h)

{.pop.}
