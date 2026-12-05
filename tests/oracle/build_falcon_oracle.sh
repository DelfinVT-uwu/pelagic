#!/bin/sh
# Builds build/falcon_oracle_{9,10} and build/falcon_keygen_oracle against a checkout of
# the reference sources. Usage:
#   tests/oracle/build_falcon_oracle.sh /path/to/reference
set -e
R="$1"
here="$(dirname "$0")"
mkdir -p "$here/../../build"
for pair in 9:falcon-512 10:falcon-1024; do
  logn="${pair%%:*}"; dir="$R/crypto_sign/${pair##*:}/clean"
  cc -O2 -w -DLOGN="$logn" -I"$dir" -I"$R/common" "$here/falcon_oracle.c" "$dir"/*.c \
    "$R/common/fips202.c" -o "$here/../../build/falcon_oracle_$logn"
done
# the keygen internals take the degree as an argument, so one binary serves both
dir="$R/crypto_sign/falcon-512/clean"
cc -O2 -w -DLOGN=9 -I"$dir" -I"$R/common" "$here/falcon_keygen_oracle.c" "$dir"/codec.c "$dir"/common.c \
  "$dir"/fft.c "$dir"/fpr.c "$dir"/rng.c "$dir"/sign.c "$dir"/vrfy.c "$R/common/fips202.c" \
  -o "$here/../../build/falcon_keygen_oracle"
