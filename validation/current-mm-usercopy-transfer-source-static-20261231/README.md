# Current-MM transfer source, metadata and static evidence

Final source commit: a82867487ba753f4026d24b52ad4bcabbd3f767e.
The six source files are listed in summary.json and publication-manifest.json.
The source documentation is docs/disk-init-current-mm-usercopy-transfer-v1.md.

No generated subject, privileged entry, guest, CR3/mode observer, copier or
physical-memory operation was executed. The original transfer/default/pins and
privileged allowlist remain unchanged. Full-kernel and runtime qualification
remain HOLD.

## Actual final checks

- The entire original 38,195-byte transfer is recovered by an exact inverse;
  all 15 non-entry functions and the single byte-store copier remain exact.
- Current HIA source: 88,464 bytes, SHA-256
  7018ed44a862489dd8e8631d1a3335fd76958ca144e53e6e0f8453552b4dd123.
- Final 10 tests, 126 metadata predicates and 14 actual ordinary HIA planner
  calls passed. Maximum instruction counts: 795 / 1,481,390, within the unchanged
  20,000,000 budget. av_load64 reads registered immutable Python arrays only;
  no x86 opcode is implemented. Accepted table arrays are synthetic data.
- The original read-only kernel compiler validator passed. Two final empty-PATH
  compiles emitted identical native.o: 60,712 bytes, SHA-256
  08d92c546811c4de4970be6ad46f8dbc101883b41993bc9057d54fea693cce50.
  All symbol records and native text remain bound after public symbol rename;
  GNU objcopy's removal of an empty relocation section and section renumbering
  are explicitly checked. ld -r output: 60,712 bytes, SHA-256
  d6a38d29066d6981a32e4fb7cda8c7b5952d07e0ec8dd06a3dc9d57559d52a40;
  zero undefined symbols. This is not a full kernel graph or stack proof.
- Strict archive readback passed all 3,481 members, including 3,026 regular files
  and 59,128,630 payload bytes: kinds, modes, sizes, hashes, one XZ stream and
  complete zero tar tail.
- Independent restored-byte checking passed 38 source bindings, all 126 final
  metadata cases and their 5,507 observed 8-byte reads. No stage data was read.

The original joint shadow producer's PD[1]=0 remains refused. This consumer
requires a selected anonymous-table parent even for an empty book. Synthetic
metadata PASS does not close that producer/terminal gap, phase transition,
alias/TLB retirement, old-frame release or saved syscall-frame integration.

## Reproduce the readback

parts.json orders three parts of the original 476,100-byte archive, SHA-256
7200c3947e0a2bfbf9ee50a6c899c0bfa9d46c8b25f72b5e58fb77d93ae1dfa0.
manifest.json indexes every member. Restore into a fresh directory outside this
capsule, then run the independent portable byte checker:

    python3 restore.py --capsule /absolute/capsule --output /absolute/fresh/restored
    python3 verify-source-traces.py --root /absolute/fresh/restored --output /absolute/fresh/readback.json

The restorer pins the whole manifest, uses bounded buffers and forbids external
processes, native loading and network operations. restore-readback.json and
source-trace-readback.json are actual completed receipts.

The archive contains full source closures, all saved metadata arrays/traces and
planner inputs/outputs, both static attempts, original kernel compiler inputs,
complete compiler-capsule provenance, and the old-MM retirement-plan review.
The latter reviews three fixed files and recomposes their author/ABI without
rerunning the parent's 24 data cases.

## Earlier observations remain intact

The first author syntax error, missing source dependency, metadata test guard
omission of the retained read-only ut_segment predicate, and first static
binder's overly strict empty-relocation assumption are retained. Failed reports
were not rewritten. Both compiler processes in the first static attempt had
already succeeded; its subsequent ELF binding failed.

Retained metadata attempts: FAIL 122/14, PASS 126/14, then final full-source-list
PASS 126/14. Totals are 374 metadata predicates and 42 ordinary planner calls.
Both static attempts contain four total original compiler invocations.
Initial author diagnostics and the first retirement dependency error are
explicit tool-observation transcriptions where redirected receipts did not
exist. The isolated retirement author check has original stdout/stderr.

The retained original fresh runtime105 observation is separate: run52941398550,
head4d96349d8f474e5cf592bfe213e6671f5e93d2e0 was at step17; artifact18334253032
existed, but only its API metadata had been read. Its name is not byte-readback
or final qualification proof. Resume52949703838 and its saved fixture remain
independently identified. Neither runtime run qualifies this new consumer.
