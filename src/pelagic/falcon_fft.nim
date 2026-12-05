## FFT over the complex numbers: a polynomial of degree n is n
## `Fpr` values, and in FFT form the real parts of the n/2 retained points are
## in slots 0 .. n/2-1 and the imaginary parts in slots n/2 .. n-1.

import ./falcon_fpr
import ./falcon_tables

{.push overflowChecks: off, rangeChecks: off.}

type Cx = tuple[re, im: Fpr]

func cadd(a, b: Cx): Cx {.inline.} = (add(a.re, b.re), add(a.im, b.im))
func csub(a, b: Cx): Cx {.inline.} = (sub(a.re, b.re), sub(a.im, b.im))
func cmul(a, b: Cx): Cx {.inline.} =
  (sub(mul(a.re, b.re), mul(a.im, b.im)), add(mul(a.re, b.im), mul(a.im, b.re)))
func cdiv(a, b: Cx): Cx {.inline.} =
  let m = inv(add(sqr(b.re), sqr(b.im)))
  let bre = mul(b.re, m)
  let bim = mul(neg(b.im), m)
  (sub(mul(a.re, bre), mul(a.im, bim)), add(mul(a.re, bim), mul(a.im, bre)))

func gm(k: int): Cx {.inline.} = (gmTab[2 * k], gmTab[2 * k + 1])

func fft*(f: var openArray[Fpr], logn: int) =
  let n = 1 shl logn
  let hn = n shr 1
  var t = hn
  var m = 2
  for u in 1 ..< logn:
    let ht = t shr 1
    let hm = m shr 1
    var j1 = 0
    for i1 in 0 ..< hm:
      let s = gm(m + i1)
      for j in j1 ..< j1 + ht:
        let x: Cx = (f[j], f[j + hn])
        let y = cmul((f[j + ht], f[j + ht + hn]), s)
        let a = cadd(x, y)
        let b = csub(x, y)
        f[j] = a.re
        f[j + hn] = a.im
        f[j + ht] = b.re
        f[j + ht + hn] = b.im
      j1 += t
    t = ht
    m = m shl 1

func ifft*(f: var openArray[Fpr], logn: int) =
  let n = 1 shl logn
  let hn = n shr 1
  var t = 1
  var m = n
  for u in countdown(logn, 2):
    let hm = m shr 1
    let dt = t shl 1
    var i1 = 0
    var j1 = 0
    while j1 < hn:
      let g = gm(hm + i1)
      let s: Cx = (g.re, neg(g.im))
      for j in j1 ..< j1 + t:
        let x: Cx = (f[j], f[j + hn])
        let y: Cx = (f[j + t], f[j + t + hn])
        let a = cadd(x, y)
        f[j] = a.re
        f[j + hn] = a.im
        let b = cmul(csub(x, y), s)
        f[j + t] = b.re
        f[j + t + hn] = b.im
      inc i1
      j1 += dt
    t = dt
    m = hm
  if logn > 0:
    let ni = p2Tab[logn]
    for u in 0 ..< n: f[u] = mul(f[u], ni)

func polyAdd*(a: var openArray[Fpr], b: openArray[Fpr], logn: int) =
  for u in 0 ..< 1 shl logn: a[u] = add(a[u], b[u])

func polySub*(a: var openArray[Fpr], b: openArray[Fpr], logn: int) =
  for u in 0 ..< 1 shl logn: a[u] = sub(a[u], b[u])

func polyNeg*(a: var openArray[Fpr], logn: int) =
  for u in 0 ..< 1 shl logn: a[u] = neg(a[u])

func polyAdjFft*(a: var openArray[Fpr], logn: int) =
  ## Adjoint in FFT form: conjugates every point.
  let n = 1 shl logn
  for u in n shr 1 ..< n: a[u] = neg(a[u])

func polyMulFft*(a: var openArray[Fpr], b: openArray[Fpr], logn: int) =
  let hn = (1 shl logn) shr 1
  for u in 0 ..< hn:
    let r = cmul((a[u], a[u + hn]), (b[u], b[u + hn]))
    a[u] = r.re
    a[u + hn] = r.im

func polyMulAdjFft*(a: var openArray[Fpr], b: openArray[Fpr], logn: int) =
  let hn = (1 shl logn) shr 1
  for u in 0 ..< hn:
    let r = cmul((a[u], a[u + hn]), (b[u], neg(b[u + hn])))
    a[u] = r.re
    a[u + hn] = r.im

func polyMulSelfAdjFft*(a: var openArray[Fpr], logn: int) =
  let hn = (1 shl logn) shr 1
  for u in 0 ..< hn:
    a[u] = add(sqr(a[u]), sqr(a[u + hn]))
    a[u + hn] = zero

func polyMulConst*(a: var openArray[Fpr], x: Fpr, logn: int) =
  for u in 0 ..< 1 shl logn: a[u] = mul(a[u], x)

func polyDivFft*(a: var openArray[Fpr], b: openArray[Fpr], logn: int) =
  let hn = (1 shl logn) shr 1
  for u in 0 ..< hn:
    let r = cdiv((a[u], a[u + hn]), (b[u], b[u + hn]))
    a[u] = r.re
    a[u + hn] = r.im

func polyInvNorm2Fft*(d: var openArray[Fpr], a, b: openArray[Fpr], logn: int) =
  let hn = (1 shl logn) shr 1
  for u in 0 ..< hn:
    d[u] = inv(add(add(sqr(a[u]), sqr(a[u + hn])), add(sqr(b[u]), sqr(b[u + hn]))))

func polyAddMulAdjFft*(d: var openArray[Fpr], bigF, bigG, f, g: openArray[Fpr], logn: int) =
  ## d = F * adj(f) + G * adj(g).
  let hn = (1 shl logn) shr 1
  for u in 0 ..< hn:
    let a = cmul((bigF[u], bigF[u + hn]), (f[u], neg(f[u + hn])))
    let b = cmul((bigG[u], bigG[u + hn]), (g[u], neg(g[u + hn])))
    d[u] = add(a.re, b.re)
    d[u + hn] = add(a.im, b.im)

func polyMulAutoAdjFft*(a: var openArray[Fpr], b: openArray[Fpr], logn: int) =
  ## Multiplication by a self-adjoint b, stored as its n/2 real values only.
  let hn = (1 shl logn) shr 1
  for u in 0 ..< hn:
    a[u] = mul(a[u], b[u])
    a[u + hn] = mul(a[u + hn], b[u])

func polyDivAutoAdjFft*(a: var openArray[Fpr], b: openArray[Fpr], logn: int) =
  let hn = (1 shl logn) shr 1
  for u in 0 ..< hn:
    let ib = inv(b[u])
    a[u] = mul(a[u], ib)
    a[u + hn] = mul(a[u + hn], ib)

func polyLdlFft*(g00: openArray[Fpr], g01, g11: var openArray[Fpr], logn: int) =
  ## LDL* decomposition of a 2x2 self-adjoint matrix, in place: g01 becomes
  ## conj(mu) with mu = g01 / g00, and g11 becomes g11 - mu * conj(g01).
  let hn = (1 shl logn) shr 1
  for u in 0 ..< hn:
    let a: Cx = (g00[u], g00[u + hn])
    let b: Cx = (g01[u], g01[u + hn])
    let c: Cx = (g11[u], g11[u + hn])
    let mu = cdiv(b, a)
    let t = cmul(mu, (b.re, neg(b.im)))
    let d = csub(c, t)
    g11[u] = d.re
    g11[u + hn] = d.im
    g01[u] = mu.re
    g01[u + hn] = neg(mu.im)

func polyLdlmvFft*(d11, l10: var openArray[Fpr], g00, g01, g11: openArray[Fpr], logn: int) =
  ## Same decomposition written to separate outputs.
  let hn = (1 shl logn) shr 1
  for u in 0 ..< hn:
    let a: Cx = (g00[u], g00[u + hn])
    let b: Cx = (g01[u], g01[u + hn])
    let c: Cx = (g11[u], g11[u + hn])
    let mu = cdiv(b, a)
    let t = cmul(mu, (b.re, neg(b.im)))
    let d = csub(c, t)
    d11[u] = d.re
    d11[u + hn] = d.im
    l10[u] = mu.re
    l10[u + hn] = neg(mu.im)

func polySplitFft*(f0, f1: var openArray[Fpr], f: openArray[Fpr], logn: int) =
  ## Splits f(x) = f0(x^2) + x f1(x^2) in FFT form.
  let hn = (1 shl logn) shr 1
  let qn = hn shr 1
  f0[0] = f[0]
  f1[0] = f[hn]
  for u in 0 ..< qn:
    let a: Cx = (f[2 * u], f[2 * u + hn])
    let b: Cx = (f[2 * u + 1], f[2 * u + 1 + hn])
    let s = cadd(a, b)
    f0[u] = half(s.re)
    f0[u + qn] = half(s.im)
    let g = gm(u + hn)
    let d = cmul(csub(a, b), (g.re, neg(g.im)))
    f1[u] = half(d.re)
    f1[u + qn] = half(d.im)

func polyMergeFft*(f: var openArray[Fpr], f0, f1: openArray[Fpr], logn: int) =
  let hn = (1 shl logn) shr 1
  let qn = hn shr 1
  f[0] = f0[0]
  f[hn] = f1[0]
  for u in 0 ..< qn:
    let a: Cx = (f0[u], f0[u + qn])
    let b = cmul((f1[u], f1[u + qn]), gm(u + hn))
    let s = cadd(a, b)
    f[2 * u] = s.re
    f[2 * u + hn] = s.im
    let d = csub(a, b)
    f[2 * u + 1] = d.re
    f[2 * u + 1 + hn] = d.im

{.pop.}
