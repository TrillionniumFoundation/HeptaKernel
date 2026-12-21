# Shared-provider import-start native102 evidence

This package retains the actual native build, saved readback, native link, and
static rejection evidence for implementation
[`4ed729a601b3cd736d551154e79caf51c21682b9`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/4ed729a601b3cd736d551154e79caf51c21682b9).
The two existing providers are shared with the authenticated runtime101 graph.
The added compact caller is the only new native object.

## Observed results

| Check | Retained result |
| --- | --- |
| Ordered native inventory | Original 101 paths and object digests, followed by one caller: 102 total |
| Existing providers | Unique export owners at importer index 25 and import-prepare index 96 |
| Caller compilation | Two identical compilations per build; zero provider recompilations |
| Independent ordinary gate | 3 objects, 5 ABI records, 2 relocations, capacity 24 |
| Compact source qualification | Explicit original 53-file release source domain, separately bound current consumer checker |
| Shared graph stack | Export frame 20,440 bytes; one call return gives 20,448; required capacity 65,440 of 65,536 bytes |
| Native ELF binding | Actual ELF64 and ELF32, complete ordinary metadata 48,832 bytes, unique appended 992-byte ABI tail |
| Bootcall inventory | 102 objects, original 3 contributors, 2,656 metadata bytes, 8 records, 5 call sites |
| Timer inventory | Original 99 objects and 672 metadata bytes retained |
| Static rejection controls | 18 without linked images; 25 with actual linked images |
| Whole runtime101 predecessor | Fresh build and saved verifier passed with 101 objects and 548 source inputs |
| Subject native, changed-image, and guest executions | 0 in this package |

The linked controls include changed original and appended ABI bytes, truncation,
an additional ABI tail, altered alignment, changed linked caller text, and the
unchanged legacy runtime101 checker's rejection of the real appended tail.
The new owner independently checks the full runtime102 contract while keeping
that legacy constraint intact.

Two native102 output trees are retained. The earlier `native102-r2` build used
the valid native101 result from the first attempt; that attempt's outer image
build failed because `/tmp` exhausted its quota. Its native link and 25 controls
qualify that specific object graph. The later `native102-r3` build uses the
successful fresh runtime101 `r2` predecessor, built with a task-private `TMPDIR`.
The retained `native-r3-driver-result.json` and archive readback establish exact
equality with that successful runtime's complete native dictionary. Reports and
object paths from these two attempts remain distinct.

## Evidence and verification

`native102-shared-raw-evidence.tar.xz` contains 2,371 original files plus its
complete `RAW-MANIFEST.json`. It preserves both new native output trees, original
object files, bootstrap assembly, linked images, controls, command logs, frozen
input bytes, and selected predecessor receipts. Existing compiler installations
and the remaining historical build intermediates retain their original
identity references. The package retains the original absolute source roots;
the current source root and compact release source root have separate custody.

The archive is 6,669,576 bytes. Its SHA-256 is
`b62787dbb10901e7f9111678df19a736a683a52ff96dc7bdc1de6181cea780b5`;
its Git blob is `3f65f0566c0360896c2091ebcba0449a944fe476`.
The full uncompressed tar has SHA-256
`286e538dd812001d7400a4f1ea241731c5ef8896ef3b8be6736a2af885486553`.
The transfer receipt retains all 102 fixed-version chunk hashes. Every archive
entry was read back against its recorded complete byte count and SHA-256.

Run from a checkout with Python 3.10 or later:

```sh
python3 -I -S -B compatibility/evidence/native-disk-init-import-start-shared-20261221-r1/verify.py
```

The reader verifies package files, the archive, every retained member, exact
receipt copies, native prefixes, source snapshots, the successful predecessor
dictionary, gate and stack records, bootcall and timer inventories, and rejection
records. Its output describes a readback of retained evidence, with zero new
compiler or guest executions. `package-index.json` is the compact file index;
complete intermediate records remain inside the archive.

## Qualification boundary

This is the shared native-owner and linked-native evidence increment. The
component stack result requires a separate proof of the complete boot graph.
The complete runtime102 transport, four runtime stack proofs, and normal and
readonly guest campaigns are tracked by their own fresh output directories.
This package records `full_runtime102_qualified=false`,
`default_runtime_selected=false`, and `full_linux_acceptance=HOLD`.

The copied 107-byte request is a logical readonly borrow within writable `.data`.
Its final physical authority, memory observations, and outside-control padding
checks belong to the separate complete image and guest campaign.
