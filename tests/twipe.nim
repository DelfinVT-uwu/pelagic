## wipe clears arrays, sequences and objects of every integer width, and the
## code generated for it carries volatile stores, which the C compiler may not
## remove even when the buffer is never read again. Observing such a removal
## from Nim would mean reading uninitialised memory, which the compiler is free
## to fold away, so the generated C is inspected instead.
import std/[osproc, strutils, os]
import ../src/pelagic/wipe

var s = @[1'u32, 2, 3]
wipe(s)
doAssert s == @[0'u32, 0, 0]
var arr = [7'u16, 8, 9]
wipe(arr)
doAssert arr == [0'u16, 0, 0]
type State = object
  a: array[4, uint64]
  b: int
var st = State(a: [1, 2, 3, 4], b: 5)
wipe(st)
doAssert st.a == [0'u64, 0, 0, 0] and st.b == 0
var empty: seq[byte]
wipe(empty)
var big = newSeq[uint64](1000)
for i in 0 ..< big.len: big[i] = uint64(i) + 1
wipe(big)
for v in big: doAssert v == 0

removeDir("build/twipe_c")
let (output, code) = execCmdEx("nim c --hints:off --warnings:off --verbosity:0 --nimcache:build/twipe_c --compileOnly tests/twipe.nim")
doAssert code == 0, output
var found = false
for f in walkFiles("build/twipe_c/*swipe.nim.c"):
  let text = readFile(f)
  if "volatile*)" in text: found = true
doAssert found, "the generated C has no volatile store for wipe"
echo "OK: wipe clears arrays, sequences and objects, and compiles to volatile stores"
