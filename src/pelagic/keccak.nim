## Keccak-f[1600] and the SHA-3 family (FIPS 202): SHA3-224/256/384/512,
## SHAKE128 and SHAKE256.
##
## Written from the FIPS 202 specification. The permutation has no
## secret-dependent branches or table lookups, so it runs in constant time
## with respect to the data being hashed.
##
## Status: experimental, not audited.

import ./[wipe, simd]

import std/[macros, strutils, sequtils]

const
  RoundConstants = [
    0x0000000000000001'u64, 0x0000000000008082'u64, 0x800000000000808a'u64,
    0x8000000080008000'u64, 0x000000000000808b'u64, 0x0000000080000001'u64,
    0x8000000080008081'u64, 0x8000000000008009'u64, 0x000000000000008a'u64,
    0x0000000000000088'u64, 0x0000000080008009'u64, 0x000000008000000a'u64,
    0x000000008000808b'u64, 0x800000000000008b'u64, 0x8000000000008089'u64,
    0x8000000000008003'u64, 0x8000000000008002'u64, 0x8000000000000080'u64,
    0x000000000000800a'u64, 0x800000008000000a'u64, 0x8000000080008081'u64,
    0x8000000000008080'u64, 0x0000000080000001'u64, 0x8000000080008008'u64]
  ## Rotation of lane x + 5y in the rho step.
  Rho = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39,
         41, 45, 15, 21, 8, 18, 2, 61, 56, 14]

type
  KeccakState* = array[25, uint64]

  Sponge* = object
    ## Incremental sponge. Use `absorb`, then `squeeze`. Once `squeeze` has
    ## been called, no more input can be absorbed.
    state: KeccakState
    rate: int          ## bytes absorbed or squeezed per permutation
    pos: int           ## current byte position inside the rate
    suffix: byte       ## domain separation bits plus the first padding bit
    squeezing: bool

proc `=destroy`*(s: Sponge) =
  ## A sponge often holds keys or seeds that were absorbed, so its state is
  ## cleared when it goes out of scope. This needs the default memory manager
  ## (ARC or ORC); under `--mm:refc` no destructor runs.
  wipe(addr s.state, sizeof(KeccakState))

func rotl(x: uint64, n: static int): uint64 {.inline.} =
  (x shl n) or (x shr (64 - n))

macro keccakRound(src, dst: static string, rc: untyped): untyped =
  ## One round with the 25 lanes in the local variables src0..src24, writing
  ## dst0..dst24. Theta, rho and pi are folded into one pass, then chi.
  var code = ""
  for x in 0 ..< 5:
    code.add "let c$1 = $2" % [$x, (0 ..< 5).mapIt(src & $(x + 5 * it)).join(" xor ")] & "\n"
  for x in 0 ..< 5:
    code.add "let d$1 = c$2 xor rotl(c$3, 1)\n" % [$x, $((x + 4) mod 5), $((x + 1) mod 5)]
  for x in 0 ..< 5:
    for y in 0 ..< 5:
      let dest = y + 5 * ((2 * x + 3 * y) mod 5)
      let r = Rho[x + 5 * y]
      let lane = "($1 xor d$2)" % [src & $(x + 5 * y), $x]
      code.add "let b$1 = $2\n" % [$dest, if r == 0: lane else: "rotl(" & lane & ", " & $r & ")"]
  for y in 0 ..< 5:
    for x in 0 ..< 5:
      code.add "$1$2 = b$2 xor ((not b$3) and b$4)\n" % [dst, $(x + 5 * y), $(y * 5 + (x + 1) mod 5), $(y * 5 + (x + 2) mod 5)]
  code.add dst & "0 = " & dst & "0 xor " & repr(rc) & "\n"
  var wrapped = "block:\n"
  for line in code.splitLines:
    if line.len > 0: wrapped.add "  " & line & "\n"
  parseStmt(wrapped)

func keccakF1600*(st: var KeccakState) =
  ## The Keccak-f[1600] permutation (24 rounds), two rounds per pass so the
  ## lanes stay in local variables.
  when simdBuild:
    if hasFeatures(FeatBmi):
      keccakF1600Raw(addr st[0])
      return
  var a0 = st[0]; var a1 = st[1]; var a2 = st[2]; var a3 = st[3]; var a4 = st[4]
  var a5 = st[5]; var a6 = st[6]; var a7 = st[7]; var a8 = st[8]; var a9 = st[9]
  var a10 = st[10]; var a11 = st[11]; var a12 = st[12]; var a13 = st[13]; var a14 = st[14]
  var a15 = st[15]; var a16 = st[16]; var a17 = st[17]; var a18 = st[18]; var a19 = st[19]
  var a20 = st[20]; var a21 = st[21]; var a22 = st[22]; var a23 = st[23]; var a24 = st[24]
  var e0, e1, e2, e3, e4, e5, e6, e7, e8, e9, e10, e11, e12: uint64
  var e13, e14, e15, e16, e17, e18, e19, e20, e21, e22, e23, e24: uint64
  for r in countup(0, 22, 2):
    keccakRound("a", "e", RoundConstants[r])
    keccakRound("e", "a", RoundConstants[r + 1])
  st[0] = a0; st[1] = a1; st[2] = a2; st[3] = a3; st[4] = a4
  st[5] = a5; st[6] = a6; st[7] = a7; st[8] = a8; st[9] = a9
  st[10] = a10; st[11] = a11; st[12] = a12; st[13] = a13; st[14] = a14
  st[15] = a15; st[16] = a16; st[17] = a17; st[18] = a18; st[19] = a19
  st[20] = a20; st[21] = a21; st[22] = a22; st[23] = a23; st[24] = a24

func xorByte(s: var Sponge, idx: int, b: byte) {.inline.} =
  s.state[idx shr 3] = s.state[idx shr 3] xor (uint64(b) shl ((idx and 7) * 8))

func initSponge(rate: int, suffix: byte): Sponge =
  Sponge(rate: rate, suffix: suffix)

func le64(b: openArray[byte], i: int): uint64 =
  for k in 0 ..< 8: result = result or (uint64(b[i + k]) shl (8 * k))

func absorb*(s: var Sponge, data: openArray[byte]) =
  doAssert not s.squeezing, "cannot absorb after squeezing"
  var i = 0
  while i < data.len and (s.pos and 7) != 0:
    s.xorByte(s.pos, data[i])
    inc s.pos
    inc i
    if s.pos == s.rate:
      keccakF1600(s.state)
      s.pos = 0
  when simdBuild:
    if s.pos == 0 and data.len - i >= s.rate and hasFeatures(FeatBmi):
      let whole = (data.len - i) div s.rate
      keccakAbsorbRaw(addr s.state[0], unsafeAddr data[i], csize_t(whole), csize_t(s.rate))
      i += whole * s.rate
  while data.len - i >= 8:
    s.state[s.pos shr 3] = s.state[s.pos shr 3] xor le64(data, i)
    s.pos += 8
    i += 8
    if s.pos == s.rate:
      keccakF1600(s.state)
      s.pos = 0
  while i < data.len:
    s.xorByte(s.pos, data[i])
    inc s.pos
    inc i

func absorb*(s: var Sponge, data: string) =
  s.absorb(data.toOpenArrayByte(0, data.high))

func finalizeAbsorb(s: var Sponge) =
  s.xorByte(s.pos, s.suffix)
  s.xorByte(s.rate - 1, 0x80'u8)
  keccakF1600(s.state)
  s.pos = 0
  s.squeezing = true

func squeeze*(s: var Sponge, output: var openArray[byte]) =
  ## Fill `output` with the next bytes of the stream. May be called
  ## repeatedly; the stream continues where it stopped.
  if not s.squeezing:
    s.finalizeAbsorb()
  var i = 0
  while i < output.len:
    if s.pos == s.rate:
      keccakF1600(s.state)
      s.pos = 0
    if (s.pos and 7) == 0 and output.len - i >= 8:
      let w = s.state[s.pos shr 3]
      for k in 0 ..< 8: output[i + k] = byte(w shr (8 * k))
      s.pos += 8
      i += 8
    else:
      output[i] = byte((s.state[s.pos shr 3] shr ((s.pos and 7) * 8)) and 0xff)
      inc s.pos
      inc i

func initShake128*(): Sponge = initSponge(168, 0x1f)
func initShake256*(): Sponge = initSponge(136, 0x1f)

func shake128*(data: openArray[byte], outLen: int): seq[byte] =
  var s = initShake128()
  s.absorb(data)
  result = newSeq[byte](outLen)
  s.squeeze(result)

func shake256*(data: openArray[byte], outLen: int): seq[byte] =
  var s = initShake256()
  s.absorb(data)
  result = newSeq[byte](outLen)
  s.squeeze(result)

func initSha3*(bits: static int): Sponge =
  when bits notin [224, 256, 384, 512]:
    {.error: "SHA-3 output size must be 224, 256, 384 or 512 bits".}
  initSponge(200 - 2 * (bits div 8), 0x06)

func sha3*(bits: static int, data: openArray[byte]): array[bits div 8, byte] =
  var s = initSha3(bits)
  s.absorb(data)
  s.squeeze(result)

func sha3_224*(data: openArray[byte]): array[28, byte] = sha3(224, data)
func sha3_256*(data: openArray[byte]): array[32, byte] = sha3(256, data)
func sha3_384*(data: openArray[byte]): array[48, byte] = sha3(384, data)
func sha3_512*(data: openArray[byte]): array[64, byte] = sha3(512, data)
