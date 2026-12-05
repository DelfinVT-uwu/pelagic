## Argon2d, Argon2i and Argon2id, version 1.3 (RFC 9106). Derives a key from a
## password with a memory-hard function.
##
## Lanes are processed one after the other, which gives the same result as
## the parallel computation the standard describes. Argon2id is the variant to
## use for passwords; Argon2d is faster but its memory access pattern depends
## on the password, and Argon2i is data-independent but weaker against
## time-memory trade-offs.

import ./[blake2, wipe]

type
  Argon2Kind* = enum
    argon2d = 0, argon2i = 1, argon2id = 2

  Argon2Error* = object of CatchableError

  Block = array[128, uint64]

const
  SyncPoints = 4
  Version = 0x13'u32

func le32(v: int): seq[byte] =
  @[byte(v and 0xff), byte((v shr 8) and 0xff), byte((v shr 16) and 0xff), byte((v shr 24) and 0xff)]

func hashLong(input: seq[byte], outLen: int): seq[byte] =
  ## H' of RFC 9106, section 3.3: BLAKE2b extended to any output length.
  let prefixed = le32(outLen) & input
  if outLen <= 64:
    return blake2b(prefixed, outLen)
  var v = blake2b(prefixed, 64)
  result = v[0 ..< 32]
  var remaining = outLen - 32
  while remaining > 64:
    v = blake2b(v, 64)
    result.add v[0 ..< 32]
    remaining -= 32
  result.add blake2b(v, remaining)

func rotr(x: uint64, n: int): uint64 {.inline.} = (x shr n) or (x shl (64 - n))

template gb(v: var array[16, uint64], a, b, c, d: int) =
  v[a] = v[a] + v[b] + 2 * (v[a] and 0xffffffff'u64) * (v[b] and 0xffffffff'u64)
  v[d] = rotr(v[d] xor v[a], 32)
  v[c] = v[c] + v[d] + 2 * (v[c] and 0xffffffff'u64) * (v[d] and 0xffffffff'u64)
  v[b] = rotr(v[b] xor v[c], 24)
  v[a] = v[a] + v[b] + 2 * (v[a] and 0xffffffff'u64) * (v[b] and 0xffffffff'u64)
  v[d] = rotr(v[d] xor v[a], 16)
  v[c] = v[c] + v[d] + 2 * (v[c] and 0xffffffff'u64) * (v[d] and 0xffffffff'u64)
  v[b] = rotr(v[b] xor v[c], 63)

func permute(v: var array[16, uint64]) =
  gb(v, 0, 4, 8, 12)
  gb(v, 1, 5, 9, 13)
  gb(v, 2, 6, 10, 14)
  gb(v, 3, 7, 11, 15)
  gb(v, 0, 5, 10, 15)
  gb(v, 1, 6, 11, 12)
  gb(v, 2, 7, 8, 13)
  gb(v, 3, 4, 9, 14)

func compress(x, y: Block): Block =
  ## G of RFC 9106, section 3.5.
  var r: Block
  for i in 0 ..< 128: r[i] = x[i] xor y[i]
  var z = r
  for row in 0 ..< 8:
    var v: array[16, uint64]
    for k in 0 ..< 16: v[k] = z[16 * row + k]
    permute(v)
    for k in 0 ..< 16: z[16 * row + k] = v[k]
  for col in 0 ..< 8:
    var v: array[16, uint64]
    for k in 0 ..< 8:
      v[2 * k] = z[2 * (8 * k + col)]
      v[2 * k + 1] = z[2 * (8 * k + col) + 1]
    permute(v)
    for k in 0 ..< 8:
      z[2 * (8 * k + col)] = v[2 * k]
      z[2 * (8 * k + col) + 1] = v[2 * k + 1]
  for i in 0 ..< 128: result[i] = z[i] xor r[i]

func loadBlock(bytes: seq[byte]): Block =
  for i in 0 ..< 128:
    for k in 0 ..< 8: result[i] = result[i] or (uint64(bytes[8 * i + k]) shl (8 * k))

func argon2*(kind: Argon2Kind, password, salt: openArray[byte], tagLen: int = 32,
             timeCost: int = 3, memoryKiB: int = 65536, lanes: int = 1,
             secret: openArray[byte] = [], associatedData: openArray[byte] = []): seq[byte] =
  ## Raw Argon2 tag of `tagLen` bytes (4 to 2^32-1). `memoryKiB` is rounded
  ## down to a multiple of 4 * lanes and must be at least 8 * lanes. The salt
  ## should be at least 8 bytes, 16 or more at random in practice. Raises
  ## `Argon2Error` for parameters outside the standard's ranges.
  if tagLen < 4: raise newException(Argon2Error, "tag length must be at least 4")
  if timeCost < 1: raise newException(Argon2Error, "time cost must be at least 1")
  if lanes < 1 or lanes > 0xffffff: raise newException(Argon2Error, "lanes must be 1 to 2^24-1")
  if salt.len < 8: raise newException(Argon2Error, "salt must be at least 8 bytes")
  if memoryKiB < 8 * lanes: raise newException(Argon2Error, "memory must be at least 8 KiB per lane")
  let memBlocks = 4 * lanes * (memoryKiB div (4 * lanes))
  let laneLen = memBlocks div lanes
  let segLen = laneLen div SyncPoints

  var h0in = le32(lanes) & le32(tagLen) & le32(memoryKiB) & le32(timeCost) & le32(int(Version)) &
             le32(ord(kind)) & le32(password.len) & @password & le32(salt.len) & @salt &
             le32(secret.len) & @secret & le32(associatedData.len) & @associatedData
  var h0 = blake2b(h0in, 64)

  var mem = newSeq[Block](memBlocks)
  for lane in 0 ..< lanes:
    mem[lane * laneLen] = loadBlock(hashLong(h0 & le32(0) & le32(lane), 1024))
    mem[lane * laneLen + 1] = loadBlock(hashLong(h0 & le32(1) & le32(lane), 1024))

  for pass in 0 ..< timeCost:
    for slice in 0 ..< SyncPoints:
      for lane in 0 ..< lanes:
        let independent = kind == argon2i or (kind == argon2id and pass == 0 and slice < 2)
        var addresses, input: Block
        if independent:
          input[0] = uint64(pass)
          input[1] = uint64(lane)
          input[2] = uint64(slice)
          input[3] = uint64(memBlocks)
          input[4] = uint64(timeCost)
          input[5] = uint64(ord(kind))
        let first = if pass == 0 and slice == 0: 2 else: 0
        if independent and first != 0:
          inc input[6]
          let zero: Block = default(Block)
          addresses = compress(zero, compress(zero, input))
        for idx in first ..< segLen:
          let cur = lane * laneLen + slice * segLen + idx
          let prev = if cur mod laneLen == 0: cur + laneLen - 1 else: cur - 1
          var rand: uint64
          if independent:
            if idx mod 128 == 0:
              inc input[6]
              let zero: Block = default(Block)
              addresses = compress(zero, compress(zero, input))
            rand = addresses[idx mod 128]
          else:
            rand = mem[prev][0]
          var refLane = int((rand shr 32) mod uint64(lanes))
          if pass == 0 and slice == 0: refLane = lane
          var area: int
          if pass == 0:
            if slice == 0: area = idx - 1
            elif refLane == lane: area = slice * segLen + idx - 1
            else: area = slice * segLen - (if idx == 0: 1 else: 0)
          else:
            if refLane == lane: area = laneLen - segLen + idx - 1
            else: area = laneLen - segLen - (if idx == 0: 1 else: 0)
          let j1 = rand and 0xffffffff'u64
          let x = (j1 * j1) shr 32
          let y = (uint64(area) * x) shr 32
          let relative = area - 1 - int(y)
          # After the last segment (slice + 1) * segLen equals laneLen, which the
          # modulo below maps to 0, as the standard requires.
          let start = if pass == 0: 0 else: (slice + 1) * segLen
          let refIdx = refLane * laneLen + (start + relative) mod laneLen
          var next = compress(mem[prev], mem[refIdx])
          if pass > 0:
            for i in 0 ..< 128: next[i] = next[i] xor mem[cur][i]
          mem[cur] = next

  var last = mem[laneLen - 1]
  for lane in 1 ..< lanes:
    for i in 0 ..< 128: last[i] = last[i] xor mem[lane * laneLen + laneLen - 1][i]
  var lastBytes = newSeq[byte](1024)
  for i in 0 ..< 128:
    for k in 0 ..< 8: lastBytes[8 * i + k] = byte(last[i] shr (8 * k))
  result = hashLong(lastBytes, tagLen)
  wipe(h0in)
  wipe(h0)
  wipe(mem)
  wipe(last)
  wipe(lastBytes)
