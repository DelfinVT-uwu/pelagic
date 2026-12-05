## Overwriting secrets before their memory is released.
##
## A plain loop or `zeroMem` over a buffer that is never read again is a dead
## store, and the C compiler removes it. Volatile stores are not removed.
##
## This clears the buffer it is given. It cannot reach copies the compiler made
## in registers or spilled to the stack, or copies the caller made.
import std/[volatile, typetraits]

proc wipe*(p: pointer, bytes: int) =
  ## Callable from `func`: it only writes the memory it is given.
  {.cast(noSideEffect).}:
    let b = cast[ptr UncheckedArray[byte]](p)
    for i in 0 ..< bytes:
      volatileStore(addr b[i], 0'u8)

proc wipe*[T](x: var openArray[T]) =
  ## Integers, arrays and plain objects; not types that point to other memory.
  static: doAssert supportsCopyMem(T), "wipe needs a type without references"
  if x.len > 0: wipe(addr x[0], x.len * sizeof(T))

proc wipe*[T](x: var seq[T]) =
  static: doAssert supportsCopyMem(T), "wipe needs a type without references"
  if x.len > 0: wipe(addr x[0], x.len * sizeof(T))

proc wipe*[T: object | tuple](x: var T) =
  ## The whole object, for example a hash state or an expanded key.
  wipe(addr x, sizeof(T))
