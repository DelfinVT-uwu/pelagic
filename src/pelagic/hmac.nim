## HMAC (RFC 2104 / FIPS 198-1) and HKDF (RFC 5869) over SHA-256 and SHA-512.

import ./sha2
import ./wipe

type HashKind* = enum
  hkSha256, hkSha512

func blockLen(k: HashKind): int = (if k == hkSha256: 64 else: 128)
func digestLen*(k: HashKind): int = (if k == hkSha256: 32 else: 64)

func rawHash(k: HashKind, parts: varargs[seq[byte]]): seq[byte] =
  case k
  of hkSha256:
    var c = initSha256()
    for p in parts: c.update(p)
    result = @(c.finish())
  of hkSha512:
    var c = initSha512()
    for p in parts: c.update(p)
    result = @(c.finish())

func hmac*(kind: HashKind, key, data: openArray[byte]): seq[byte] =
  ## Keys longer than the hash block are hashed first, as RFC 2104 requires.
  var k = @key
  if k.len > blockLen(kind):
    k = rawHash(kind, k)
  k.setLen(blockLen(kind))
  var inner = newSeq[byte](k.len)
  var outer = newSeq[byte](k.len)
  for i in 0 ..< k.len:
    inner[i] = k[i] xor 0x36'u8
    outer[i] = k[i] xor 0x5c'u8
  result = rawHash(kind, outer, rawHash(kind, inner, @data))
  wipe(k)
  wipe(inner)
  wipe(outer)

func hkdfExtract*(kind: HashKind, ikm, salt: openArray[byte]): seq[byte] =
  ## An empty salt is replaced by a string of zero bytes, per RFC 5869 section 2.2.
  if salt.len == 0:
    hmac(kind, newSeq[byte](digestLen(kind)), ikm)
  else:
    hmac(kind, salt, ikm)

func hkdfExpand*(kind: HashKind, prk, info: openArray[byte], length: int): seq[byte] =
  ## `length` may not exceed 255 times the hash length.
  if length < 0 or length > 255 * digestLen(kind):
    raise newException(ValueError, "HKDF output length out of range")
  var previous: seq[byte]
  var counter = 1'u8
  while result.len < length:
    var input = previous
    input.add info
    input.add counter
    wipe(previous)
    previous = hmac(kind, prk, input)
    wipe(input)
    result.add previous
    inc counter
  wipe(previous)
  result.setLen(length)

func hkdf*(kind: HashKind, ikm, salt, info: openArray[byte], length: int): seq[byte] =
  var prk = hkdfExtract(kind, ikm, salt)
  result = hkdfExpand(kind, prk, info, length)
  wipe(prk)
