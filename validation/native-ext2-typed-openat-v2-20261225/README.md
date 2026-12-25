# Typed ext2 parent traversal v2 qualification

The complete new public `native_ext2_typed_openat_v2` export and the exact
original `native_ext2_dir_linear` provider passed 452 native host calls:
236 new parent cases and 216 retained parent-free v1 cases. All three
complete buffers and accessible mapping canaries were compared, with
read-only image/path mappings and guard pages at each logical end.

`source-report.json` records six passing tests, 236 independent-model and
236 complete production preparation IR cases, four returned-wrong-result
semantic controls, and seven actual host Linux directory-relative open
comparisons. The source interpreter used no synthetic helpers. The
preparation projection was supplemental; the native corpus called the
complete public export and its publication path.

`native-report.json` records four repeatable empty-PATH compilations,
native two-object/three-record/one-relocation prelink admission, sealed
linker inputs, strict loader metadata, complete linked/loaded text checks,
and the unchanged stack policy. The v2 export requires 64,288 of the fixed
65,536 bytes under the existing factor-three plus 4,096-byte reserve rule.

`complete-evidence.tar.gz` retains the complete source snapshot, both
compiler outputs, objects and linked subject, gate input/output/workspace,
command streams, all 452 call records, and 318 distinct compressed full
input/expected/actual buffer blobs. The archive has 402 regular-file
members, 4,981,972 uncompressed bytes and 911,924 compressed bytes.

* Archive SHA-256:
  `07456ec5e92c1e0af69b1b44dba8cba73caa69a3bbfa772995671c55fa33e6f4`.
* `archive-manifest.json` binds every archive path, length and SHA-256.
* `summary.json` binds the archive, manifest, source, native objects and
  linked subject. Every archive member was read back and compared before
  saving the summary.

Absolute paths inside the raw receipts identify the actual execution
locations; they are not portable installation paths. `native/inputs/`
contains the preserved repository-relative source snapshot, and all other
raw artifacts use their recorded basenames inside `native/`.

Only the final complete campaigns in this archive count as qualification.
During development, the native compiler rejected the obsolete unreachable
rejection block; the deterministic derivation now removes and inversely
restores it. A later attempt stopped before compilation when the shared
workspace ran out of disk space. The final native campaign used a fresh
directory on independent temporary storage. Neither failed attempt is
counted as a passing native call or qualification.

This evidence includes no guest calls, no default-runtime adoption, and no
whole-kernel completion claim. Reproduction commands and explicit scope
are in [`docs/native-ext2-typed-openat-v2.md`](../../docs/native-ext2-typed-openat-v2.md).
