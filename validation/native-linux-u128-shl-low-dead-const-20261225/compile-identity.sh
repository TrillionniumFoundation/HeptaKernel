#!/bin/sh
set -eu
# Inputs: pinned fixed compiler, exact previous qualified candidate, new candidate.
compiler=$1
prior=$2
candidate=$3
test "$(sha256sum "$compiler" | cut -d' ' -f1)" = f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07
test "$(git hash-object "$prior")" = 4cee9fc4b0e9836ed198a585bc74187cd72ace60
test "$(git hash-object "$candidate")" = 0b0ec3970a373919bd82bc234ac72eb4ca925a17
for i in 1 2; do
  env -i PATH='' "$compiler" < "$prior" > "prior-$i.o"
  env -i PATH='' "$compiler" < "$candidate" > "new-$i.o"
  test "$(sha256sum "prior-$i.o" | cut -d' ' -f1)" = 0d78a2543119809ae18fc9d318bdb2cba4ff708f40430e33a9d932456b949331
  test "$(sha256sum "new-$i.o" | cut -d' ' -f1)" = a8380544fdf6d774e1133fec05a2a4cd0c6b2dfda0576381feef266706717e47
done
