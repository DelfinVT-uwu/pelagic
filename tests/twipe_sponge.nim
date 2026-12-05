## The destructor of a sponge clears its state. It is called explicitly and the
## state is read back while the object is still alive.
include ../src/pelagic/keccak

var sp = initShake256()
sp.absorb(@[byte 1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
var before = 0'u64
for v in sp.state: before = before or v
doAssert before != 0, "the sponge held no data, so the check shows nothing"
`=destroy`(sp)
var after = 0'u64
for v in sp.state: after = after or v
doAssert after == 0, "the destructor left the sponge state in memory"

var copy1 = initShake256()
copy1.absorb(@[byte 7, 7, 7])
let expected = block:
  var c = copy1
  var o: array[16, byte]
  c.squeeze(o)
  o
var o2: array[16, byte]
copy1.squeeze(o2)
doAssert o2 == expected, "copying a sponge changed its output"
echo "OK: the sponge destructor wipes its state, copies still work"
