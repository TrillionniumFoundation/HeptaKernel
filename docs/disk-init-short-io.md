# Short addressing for disk I/O

Add `--short-io` to a disk init build with `--short-views-compiler`. This
changes slots 64 through 74. It uses the existing short HIA compiler
and preserves the VFS syscall, copy planner and stat interfaces.

Run all host checks with a compatibility build containing the block14
ownership variant and its three predecessors.

```sh
python3 -I -S -B tests/test_disk_init_short_io.py \
  --build "$BLOCK14_PARENT" --compiler "$OUT/short/compiler-rebuilt-2" \
  --core-compiler "$CORE"
```

Each provider must reproduce its original bytes. Two shortened builds
must agree. The comparison checks all 33,260 instructions, including
branch targets and nine external calls, plus the ABI records and symbols.
The resulting text shrinks from 212,879 to 190,965 bytes. With 16-byte
alignment the linked image saves 21,888 bytes.

Both sets of VFS dispatchers and all four ownership providers are covered
by the host test. Each of the eight bundles contains 14 objects and 23
ABI records. The native HIA gate admits the active dispatcher and owner
objects together with the eleven selected providers. The two kernel
images and the compatibility relink must match this selection.

The host test exercises 48,526 guarded calls against independent byte
models for sequential and positional I/O, metadata and user buffers. It
also rejects 28 object mutations. Full Linux acceptance remains HOLD.
