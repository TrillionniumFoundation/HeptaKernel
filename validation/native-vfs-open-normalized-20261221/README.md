# Normalized open owner qualification — 2026-12-21

This is a fresh native execution of the bounded provider in
[the implementation guide](../../docs/native-vfs-open-normalized.md).
The HIA source is `src/x86_vfs_open_normalized.hepta`.
It adds repeated leading slashes, regular-file suffix errors, O_DIRECTORY,
and early O_CREAT|O_DIRECTORY rejection within the existing resident namespace.

## Observed results

- 645 fixtures, 2,063 native owner/router calls, 126 retained-provider reference calls.
- A 32-object graph with 70 ABI records and 47 relocations; exactly object 3 is replaced.
  The other 31 objects are rehashed and the complete graph is admitted and linked again.
- Seven additional interoperability calls cover the existing legacy-open adapter and
  opening through the new owner followed by reading through the unchanged I/O owner.
- 293 raw Linux openat comparisons on the recorded host kernel `7.0.0-38-generic`.
- Four normally returning incorrect native implementations detected.
- One protected-memory invalid-flag check.
- Three source/ABI tamper controls, six donor controls, and six optimized-Python
  entry refusals. The Makefile entry runs the offline contract checks.

The compiler, source, object, loaded-text, root-trace and linked-library identities
are recorded in `report.json`. Complete roots and the native graph remain at the
remote paths recorded there. `execution.json` retains the exact commands, input
identities and exit codes for this R2 run. The corresponding stdout is included.
The preceding interrupted local session and the remote R1 run contribute no
additional execution counts to this receipt.

The old and new open owners were freshly compiled twice. The other graph objects
were retained with exact identity checks; this receipt does not describe them as
fresh compilations. The Linux differential used the recorded host kernel, not the
repository's pinned Linux reference kernel.

## Reproduce

Run `make test-vfs-open-normalized-contract`, then use the explicit graph build
and execution commands documented in the implementation guide with qualified
Core and views compilers and a valid donor graph. All new output paths must be
empty. The exact observed invocation is also in `execution.json`.

The default boot image still selects its existing provider. Guest executions are
zero for this increment and whole-Linux acceptance remains HOLD.
