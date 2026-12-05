## Internal checks of Classic McEliece that random keys do not reach: a
## permutation with a repeated value must be refused while consecutive values
## are accepted, the control bits fill exactly the bytes the secret key
## reserves, and the Benes network built from them realises the permutation.
import std/random
include ../src/pelagic/mceliece

var rng = initRand(7)
for p in [Mce348864, Mce460896]:
  var perm = newSeq[uint32](p.size)
  for i in 0 ..< p.size: perm[i] = uint32(i)
  var pi: seq[int16]
  var accepted = false
  for attempt in 0 ..< 60:
    var f = newSeq[Gf](p.t)
    for i in 0 ..< p.t: f[i] = Gf(rng.rand(p.size - 1))
    let g = p.genpolyGen(f)
    if not g.ok: continue
    rng.shuffle(perm)
    if p.pkGen(g.poly, perm, pi).ok:
      accepted = true
      var dup = perm
      dup[5] = dup[9]
      doAssert not p.pkGen(g.poly, dup, pi).ok, "a repeated permutation value must be refused"
      break
  doAssert accepted, p.name & ": no permutation of consecutive values was accepted"

  var shuffled = newSeq[int16](p.size)
  for i in 0 ..< p.size: shuffled[i] = int16(i)
  rng.shuffle(shuffled)
  let cb = controlBitsFromPermutation(shuffled, p.gfbits, p.size)
  doAssert cb.len == p.condBytes, p.name & ": control bits have the wrong length"
  var test = newSeq[Gf](p.size)
  for i in 0 ..< p.size: test[i] = Gf(i)
  applyBenes(test, cb, p.gfbits, p.size)
  for i in 0 ..< p.size: doAssert int16(test[i]) == shuffled[i]
echo "OK: Classic McEliece internal checks"
