# Native supplied-value getrusage qualification, 2026-12-20

The HIA supplied-value selector and projection completed **223 real native
entries**: 211 production entries (150 successes and 61 ordinary refusals) and
12 provider-status controls. The independent saved-result command also passed,
adding no native entries. The host campaign took 408.014 seconds and the saved
verification took 4.840 seconds, within their original 1,800/300-second budgets.

Executed source: local commit `dd272ea2f4b7672d8ba1620d7d85b66fbee77132`.
Published source: `c70f75c6e3fdbd4ab734086ff89b016d9cefc088`.
Both have the complete tree `a2170cb5e3c34e37757e09577c637d260d6150e9`.
All 88 source files were compared with their exact Git blobs and all eight
producer files were compared before and after the campaign. They were unchanged.

The generated native graph contains two objects, four exports, five ABI records,
one external relocation, and 1,664 metadata bytes. Its measured standalone stack
requirement is 23,296 bytes under the existing 65,536-byte policy, including the
original threefold capacity factor and 4,096-byte reserve.

## Behavior and evidence

The public selector uses the low 32 bits of its scalar argument, matching Linux's
`int who` boundary. SELF, CHILDREN and THREAD select their respective supplied
88-byte aggregates. The provider writes a private 144-byte stage; the caller
publishes those bytes only after a full 64-bit zero status. Cases include
nonzero upper argument bits, rejected internal BOTH, malformed selected and
unselected aggregates, differing page units, time/count boundaries, repeated
calls, and all outer buffer lengths. Nine controls return `1 << 32`; three
invalid selectors avoid the controlled provider entirely.

The complete archive includes all regular files in the build/output tree, all
eight exact producer inputs, the independent source review and the publication
mapping. It preserves both production and controlled native objects and shared
libraries, compiler stdout/stderr, admission artifacts, full native reports,
the 223-entry campaign, 892 four-phase journal records, 416 retained guarded
allocations, raw before/after observations, final readbacks, all source copies,
driver source, and original command receipts. No files in those enumerated
trees were omitted. The archive has 350 members, including its manifest.

`complete-evidence.tar.xz` is 568,624 bytes, SHA-256
`5da70fd7531ccb7c8d45f68e2a0c0dff5fcc37581e368e3075412601932e733b`.
The uncompressed TAR is 14,499,840 bytes, SHA-256
`6a1438b0b68269e38e4b53fe6aab8b5560fba01d047ed06a1845dbc6af4b664b`.

From this directory, run:

```sh
python3 -I -S -B verify_archive.py
```

The verifier reads every archived byte and mode, verifies the source and producer
identities, reconciles command results, native reports, journal counts, complete
guarded observations and final allocations, and checks the saved replay receipt.
It never loads a shared library, runs a compiler, or starts a guest.

## Remaining integration work

These are HIA calls over caller-supplied coherent aggregates. Actual scheduler
sampling, current-task authority, locking and concurrent snapshots, user-memory
copyout, default syscall dispatch, and guest execution remain separate work.
The actual Linux `getrusage` syscall count is zero; full Linux acceptance remains
`HOLD`. The existing accounting provider and default kernel paths are unchanged.
