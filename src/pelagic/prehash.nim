## Message formatting for HashML-DSA (FIPS 204, algorithm 4) and HashSLH-DSA
## (FIPS 205, algorithm 23): both sign 0x01 || |ctx| || ctx || OID || digest.

import ./[keccak, sha2]

type
  PreHash* = enum
    ## Hash functions the two standards allow. SHAKE128 and SHAKE256 are used
    ## with 256 and 512 output bits.
    phSha224, phSha256, phSha384, phSha512, phSha512_224, phSha512_256,
    phSha3_224, phSha3_256, phSha3_384, phSha3_512, phShake128, phShake256

func preHashed*(message: openArray[byte], hash: PreHash, context: openArray[byte]): seq[byte] =
  ## The caller checks that the context is at most 255 bytes.
  let digest = case hash
    of phSha224: @(sha224(message))
    of phSha256: @(sha256(message))
    of phSha384: @(sha384(message))
    of phSha512: @(sha512(message))
    of phSha512_224: @(sha512_224(message))
    of phSha512_256: @(sha512_256(message))
    of phSha3_224: @(sha3_224(message))
    of phSha3_256: @(sha3_256(message))
    of phSha3_384: @(sha3_384(message))
    of phSha3_512: @(sha3_512(message))
    of phShake128: shake128(message, 32)
    of phShake256: shake256(message, 64)
  const oidLast = [4'u8, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12]
  result = @[1'u8, byte context.len]
  result.add context
  result.add [0x06'u8, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, oidLast[ord(hash)]]
  result.add digest
