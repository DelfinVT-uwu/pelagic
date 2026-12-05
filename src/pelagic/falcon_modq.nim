## Arithmetic modulo q = 12289 for Falcon: negacyclic number theoretic
## transforms over Z_q[x] / (x^n + 1). Plain arithmetic, used on public data
## (verification) and in key generation, where the reference is not constant
## time either.

const q* = 12289'u32

func powMod*(b, e: uint32): uint32 =
  var base = b mod q
  var exp = e
  result = 1
  while exp > 0:
    if (exp and 1) == 1: result = result * base mod q
    base = base * base mod q
    exp = exp shr 1

func inverse*(a: uint32): uint32 = powMod(a, q - 2)

func reverseBits*(x, bits: int): int =
  for i in 0 ..< bits:
    result = (result shl 1) or ((x shr i) and 1)

func ntt*(a: var seq[uint32], logn: int, root: uint32) =
  ## In-place cyclic transform of length 2^logn with the given primitive root.
  let n = 1 shl logn
  for i in 0 ..< n:
    let j = reverseBits(i, logn)
    if i < j: swap(a[i], a[j])
  var len = 2
  while len <= n:
    let wlen = powMod(root, uint32(n div len))
    var i = 0
    while i < n:
      var w = 1'u32
      for j in 0 ..< len div 2:
        let u = a[i + j]
        let v = a[i + j + len div 2] * w mod q
        a[i + j] = (u + v) mod q
        a[i + j + len div 2] = (u + q - v) mod q
        w = w * wlen mod q
      i += len
    len = len shl 1

func rootPsi*(logn: int): uint32 = powMod(11, (q - 1) div uint32(2 shl logn))

func toNtt*(a: seq[uint32], logn: int): seq[uint32] =
  ## Negacyclic transform: scaling coefficient i by psi^i, with psi a primitive
  ## 2n-th root of unity, turns arithmetic modulo x^n + 1 into a cyclic one.
  let n = 1 shl logn
  let psi = rootPsi(logn)
  result = newSeq[uint32](n)
  var s = 1'u32
  for i in 0 ..< n:
    result[i] = a[i] * s mod q
    s = s * psi mod q
  ntt(result, logn, psi * psi mod q)

func fromNtt*(a: seq[uint32], logn: int): seq[uint32] =
  let n = 1 shl logn
  let psi = rootPsi(logn)
  var x = a
  ntt(x, logn, inverse(psi * psi mod q))
  let psiInv = inverse(psi)
  result = newSeq[uint32](n)
  var s = inverse(uint32(n))
  for i in 0 ..< n:
    result[i] = x[i] * s mod q
    s = s * psiInv mod q

func mulNegacyclic*(a, b: seq[uint32], logn: int): seq[uint32] =
  var x = toNtt(a, logn)
  let y = toNtt(b, logn)
  for i in 0 ..< x.len: x[i] = x[i] * y[i] mod q
  fromNtt(x, logn)

