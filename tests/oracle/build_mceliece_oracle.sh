#!/bin/sh
# Builds build/mceliece_oracle_<set> for every Classic McEliece set against a
# checkout of the reference sources. Usage:
#   tests/oracle/build_mceliece_oracle.sh /path/to/reference
set -e
R="$1"
here="$(dirname "$0")"
mkdir -p "$here/../../build"
for d in "$R"/crypto_kem/mceliece*; do
  n="$(basename "$d")"
  NS="PQCLEAN_$(echo "$n" | tr a-z A-Z)_CLEAN"
  cc -O2 -w -DNS="$NS" -I"$d/clean" -I"$R/common" "$here/mceliece_oracle.c" "$d"/clean/*.c \
    "$R/common/fips202.c" "$R/common/aes.c" -o "$here/../../build/${n}_oracle"
done
