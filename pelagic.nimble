version       = "0.0.1"
author        = "DelfinVT-uwu <DelfinVT@proton.me>"
description   = "Experimental cryptography library for Nim, with post-quantum algorithms. Not audited."
license       = "Apache-2.0"
srcDir        = "src"
requires "nim >= 2.0.0"

task testCore, "Portable tests that need no external tools":
  for t in ["tkeccak", "tsha2", "tx25519", "taead", "tblake2", "taes", "ted25519",
            "tfield25519", "tmldsa", "tmldsa_math", "tmldsa_robust", "targon2",
            "tfrodokem", "thqc", "thqc_code", "twycheproof", "twipe", "twipe_sponge", "tfuzz",
            "tfalcon", "tfalcon_norm", "tfalcon_kat", "tfalcon_fpr", "tfalcon_fft",
            "tkat"]:
    exec "nim c -r -d:release --outdir:build tests/" & t & ".nim"
  exec "nim c -r -d:release --outdir:build tests/tmceliece_kat.nim all"
  exec "nim c -r -d:release --outdir:build tests/tmceliece_internal.nim"

task test, "Run the test suite":
  exec "nim c -r --outdir:build tests/tkeccak.nim"
  exec "nim c -r --outdir:build tests/tmlkem.nim"
  exec "nim c -r --outdir:build tests/tsha2.nim"
  exec "nim c -r -d:release --outdir:build tests/tmldsa.nim"
  exec "nim c -r -d:release --outdir:build tests/tmldsa_math.nim"
  exec "nim c -r -d:release --outdir:build tests/tmldsa_robust.nim"
  exec "nim c -r -d:release --outdir:build tests/tmldsa_openssl.nim"
  exec "nim c -r -d:release --outdir:build tests/tslhdsa.nim"
  exec "nim c -r -d:release --outdir:build tests/tslhdsa_openssl.nim"
  exec "nim c -r -d:release --outdir:build tests/tslhdsa_robust.nim"
  exec "nim c -r --outdir:build tests/tx25519.nim"
  exec "nim c -r --outdir:build tests/taead.nim"
  exec "nim c -r --outdir:build tests/tblake2.nim"
  exec "nim c -r -d:release --outdir:build tests/targon2.nim"
  exec "nim c -r -d:release --outdir:build tests/tfrodokem.nim"
  exec "nim c -r -d:release --outdir:build tests/taes.nim"
  exec "nim c -r -d:release --outdir:build tests/thqc.nim"
  exec "nim c -r -d:release --outdir:build tests/thqc_code.nim"
  exec "nim c -r -d:release --outdir:build tests/twycheproof.nim"
  exec "nim c -r -d:release --outdir:build tests/twipe.nim"
  exec "nim c -r -d:release --outdir:build tests/twipe_sponge.nim"
  exec "nim c -r -d:release --outdir:build tests/tfalcon.nim"
  exec "nim c -r -d:release --outdir:build tests/tfuzz.nim"
  exec "nim c -r -d:release --outdir:build tests/tfalcon_norm.nim"
  exec "nim c -r -d:release --outdir:build tests/tfalcon_kat.nim"
  exec "nim c -r -d:release --outdir:build tests/tfalcon_fpr.nim"
  exec "nim c -r -d:release --outdir:build tests/tfalcon_fft.nim"
  exec "nim c -r -d:release --outdir:build tests/tmceliece_kat.nim all"
  exec "nim c -r -d:release --outdir:build tests/tmceliece_internal.nim"
  when defined(amd64) and not defined(windows):
    for t in ["tsimd", "taes", "taead", "tsha2", "tx25519", "ted25519", "tmlkem", "tmldsa", "tmldsa_math", "twycheproof", "tblake2", "tkeccak"]:
      exec "nim c -r -d:release -d:pelagicSimd --outdir:build tests/" & t & ".nim"
  # needs a checkout of the reference sources; skipped when unset
  if existsEnv("PELAGIC_REFERENCE"):
    exec "sh tests/oracle/build_falcon_oracle.sh " & getEnv("PELAGIC_REFERENCE")
    exec "nim c -r -d:release --outdir:build tests/tfalcon_oracle.nim"
    exec "nim c -r -d:release --outdir:build tests/tfalcon_keygen_parts.nim"
    exec "python3 tests/check_falcon_tables.py " & getEnv("PELAGIC_REFERENCE")
    exec "sh tests/oracle/build_mceliece_oracle.sh " & getEnv("PELAGIC_REFERENCE")
    exec "nim c -r -d:release --outdir:build tests/tmceliece.nim all"
  # needs the HQC reference sources (v5.1.0); skipped when unset
  if existsEnv("PELAGIC_HQC_REF"):
    exec "sh tests/oracle/build_hqc_oracle.sh " & getEnv("PELAGIC_HQC_REF")
    exec "nim c -r -d:release --outdir:build tests/thqc_oracle.nim"
  exec "nim c -r -d:release --outdir:build tests/tfield25519.nim"
  exec "nim c -r --outdir:build tests/ted25519.nim"
  exec "cc tests/oracle/hybrid_oracle.c -o build/hybrid_oracle -lcrypto"
  exec "nim c -r --outdir:build tests/thybrid.nim"
  exec "nim c -r -d:release --outdir:build tests/tkat.nim"

task timing, "Statistical timing-leak check (slow, machine dependent)":
  exec "nim c -r -d:danger --outdir:build tests/ttiming.nim 100000"
