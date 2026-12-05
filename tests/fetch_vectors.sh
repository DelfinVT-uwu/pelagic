#!/bin/sh
# Downloads the large NIST ACVP signature vectors for SLH-DSA (about 70 MB),
# which are not stored in the repository. Needs curl.
set -e
dir="$(dirname "$0")/vectors/acvp"
base="https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files"
for n in sigGen sigVer; do
  for f in prompt expectedResults; do
    curl -fsSL "$base/SLH-DSA-$n-FIPS205/$f.json" -o "$dir/slhdsa-$n-FIPS205.$f.json"
  done
done
