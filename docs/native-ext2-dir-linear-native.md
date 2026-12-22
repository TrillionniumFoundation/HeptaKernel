# Native ext2 directory payload qualification

`native_ext2_dir_linear` now has actual native semantic and composition evidence in addition to its earlier compile-only checkpoint. The earlier `validation/native-ext2-dir-linear-source-20261222` report still records exactly its original two compilations and zero native calls. The new batch is retained separately in `validation/native-ext2-dir-linear-20261222`.

## Boundary

The function accepts a complete immutable resident ext2 image, an exactly eight-byte little-endian inode request, and a private mutable output view. Both input views are read-only. The borrowed-view metadata is `[6,6,7]`; the result is the complete directory length or a two's-complement negative errno. The existing ABI file remains authoritative.

The original ext2 profile qualifies the superblock, geometry, features, allocated inode and mapped blocks. The new entry requires a directory, a nonempty block-aligned size no greater than one MiB or the declared volume, and sufficient output. It resolves all directory data and indirect blocks before the first output store. Holes and allocation failures leave the entire output unchanged. Success writes exactly the directory prefix and preserves the suffix. The unchanged twelve-helper inverse is checked against the pinned complete original source before native compilation and again during replay.

The output is raw directory data. A structurally invalid directory record is deliberately preserved by the mapper and then rejected without writes by `native_ext2_dir_snapshot`. Record validation, name validation and dirent emission remain downstream boundaries.

## Actual new execution

The fresh batch compiled the mapper, snapshot and existing dirent emitter twice each with the locked Views compiler, checked byte-identical object pairs and their exact ABI metadata, and compiled three diagnostic source mutants twice each. The locked Core compiler compiled the original native prelink gate once. All six ordinary objects were admitted by the actual native gate before linking from the same sealed object bytes. Their complete object text was compared with the linked ELF and the loaded native memory.

The native batch and a separate saved replay each executed:

| Actual function category | Calls per round |
| --- | ---: |
| Directory mapper | 40 |
| Directory snapshot | 107 |
| `linux_dirent64` emitter | 673 |
| Source-compiled diagnostic mutants | 3 |
| Original native admission gate | 6 |

The mapper calls comprise the 33 independent raw-format fixtures, six original e2fsprogs directory/image pairs, and one mapper-success/snapshot-refusal composition. The maximum fixture has 1,024 distinct permuted physical data blocks, genuine direct/single/double pointer tables, and a complete one MiB logical directory. Its 1,026 live entries are drained to EOF. The six real image directories contain a further 249 live entries. Every emitted inode, raw name, type and next-live cookie is checked. For the original images these values also agree with the unchanged debugfs listings and inode stat output.

The three compiled controls deliberately accept a final directory hole, omit the declared-volume bound, or repeat the first logical block during copying. Each is admitted and executed on a selected counterexample; the independent whole-buffer oracle detects its error. These calls and six control compilations are reported separately from subject calls and compilations.

Every subject call uses disjoint guarded memory. The complete image and inode request mappings are read-only; logical ends abut inaccessible pages. The output and accessible canary regions are checked in full, including preserved suffixes and error outputs. Snapshot and emitter calls retain their own mutable request semantics. No full image is extracted to disk: source images and observed/expected buffers are retained as lossless compressed content-addressed files, with raw and compressed size/hash receipts.

## Composition and replay scope

The host harness calls three separately compiled HIA functions in sequence. Each snapshot consumes bytes actually returned by the native mapper. Each emitter consumes slots actually returned by the native snapshot. A snapshot batch is completely drained before its successor cursor is used. This evidence does not establish a single HIA caller spanning all three borrowed-root interfaces.

The saved verifier rechecks the source closure, original compiler qualifications, every retained artifact and compiled control, the linked/loaded text, and all six gate admissions. It regenerates source-derived inputs and independent expected results, re-executes all retained calls, and requires byte-for-byte equality of the complete compressed case stream after decoding. It performs zero new HIA compilations. This is reproducible execution evidence; it is not an authentication theorem for an arbitrary malicious report author.

The synthetic ext2 images are selected raw-format fixtures, not fsck-qualified filesystems. The three original images were produced and checked by the previously retained 28 e2fsprogs commands; this native batch runs zero additional e2fsprogs commands. Neither source nor native evidence claims a Linux ext2 mount, a complete getdents64 syscall, FD/OFD locking or publication, device I/O, a guest boot, or default kernel integration. Guest executions remain zero and full Linux acceptance remains HOLD.

## Reproduction

Use the unchanged qualified Core and Views tools and fresh output directories:

```sh
python3 -I -S -B tests/test_ext2_dir_linear.py \
  --core-compiler build/hia-bootstrap/native-compiler-rebuilt-2 \
  --views-compiler-dir build/hia-link-views-bootstrap \
  --output build/native-ext2-dir-linear
python3 -I -S -B tests/test_ext2_dir_linear.py \
  --verify-only build/native-ext2-dir-linear/report.json \
  --output build/native-ext2-dir-linear-saved
```

The standalone Make fragment provides `native-ext2-dir-linear` and `native-ext2-dir-linear-verify`. Saved replay consumes its retained compiler and artifact identities; it does not accept replacement compiler arguments. Replaying the original archived report requires restoring its recorded paths and host tool identities. A different host should run a fresh campaign and preserve its own receipts.
