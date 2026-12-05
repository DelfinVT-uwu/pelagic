#!/bin/sh
# Builds build/hqc_oracle_{1,3,5} against a checkout of
# the HQC reference sources (release v5.1.0). Usage:
#   tests/oracle/build_hqc_oracle.sh /path/to/hqc
set -e
R="$1"
here="$(dirname "$0")"
mkdir -p "$here/../../build"
for n in 1 3 5; do
  cc -O2 -w -I"$R/src/common" -I"$R/src/common/hqc-$n" -I"$R/src/ref" -I"$R/src/ref/hqc-$n" -I"$R/lib/fips202" \
    "$here/hqc_oracle.c" "$R"/src/common/code.c "$R"/src/common/hqc-kem.c "$R"/src/common/symmetric.c \
    "$R"/src/common/crypto_memset.c "$R"/src/ref/gf2x.c "$R"/src/ref/gf.c "$R"/src/ref/hqc.c \
    "$R"/src/ref/parsing.c "$R"/src/ref/reed_muller.c "$R"/src/ref/reed_solomon.c "$R"/src/ref/vector.c \
    "$R"/lib/fips202/fips202.c -o "$here/../../build/hqc_oracle_$n"
done
