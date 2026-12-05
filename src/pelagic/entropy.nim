## Random bytes from the operating system.

import std/sysrand

type EntropyError* = object of CatchableError

proc randomBytes*(n: int): seq[byte] =
  ## Raises `EntropyError` rather than returning weak or partial output.
  result = newSeq[byte](n)
  if not urandom(result):
    raise newException(EntropyError, "the operating system could not provide random bytes")
