# Four-object Linux I/O entry with sealed build inputs

This follow-up repeats the complete local Linux-number I/O host campaign after
adopting the sealed native-object admission/link helper. The four-object build
supplies all four recorded compiler-output SHA-256 values to that helper and
requires the admitted hashes to equal all linked-object bindings. The helper's
source is included in both the outer build's and test campaign's frozen inputs.

The actual Make target completed with **PASS**, exit code 0: 3,221 complete
request/user/state comparisons, 137 independent object-model history calls,
60 protected-memory calls, 72 real Linux raw syscall comparisons and seven
normally returning compiled controls detected. These repeat the original
semantic scope; their counts must not be represented as new syscall coverage.

The new entry source, compiled entry object and all three original provider
objects have exactly the same hashes as the preceding host-r2 campaign. The
admission/link input snapshots have all four Linux memfd seals (`15`). Native
gate input, metadata reads, link inputs and complete linked text are bound to
those same object bytes.

`sealed-host-r1-artifacts.tar.xz` retains every regular output file from this
follow-up. `artifact-index.json.gz` records complete per-member identities;
each archived member was read back and matched. `report.json.gz` is the exact
final report, and `summary.json` records the report hash, unchanged compiled
objects, four admitted/linked hashes and counts.

```sh
make test-linux-vfs-io \
  HEPTA_COMPILER=/tmp/heptakernel-tools/core/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/tmp/heptakernel-tools/views \
  NATIVE_LINUX_VFS_IO_HOST_OUTPUT=/tmp/heptakernel-linux-entry-build/sealed-host-r1
```

These are current local executions using restored hash-verified compiler
artifacts. This publication does not claim a new compiler bootstrap, remote CI
success, guest execution or full Linux closure. Full Linux remains **HOLD**.
