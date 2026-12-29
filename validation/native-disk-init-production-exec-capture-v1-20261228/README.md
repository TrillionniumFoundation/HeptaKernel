# Owned exec argv/envp capture: retained native evidence

## Git archive parts

The unchanged 17,905,560-byte capsule is supplied in three files named `raw-evidence.tar.xz.part-00` through `raw-evidence.tar.xz.part-02`, with `archive-index.json` binding their exact order, offsets, lengths and hashes. Its assembled SHA-256 remains `2a24d61d43d65bffd3fbe293450852da22acee297c2cae7e1f821f356266a3b4`. The original complete file remains in the acquisition workspace; Git publishes the parts because a single base64 request exceeds the transport's 16 MiB body limit.

The packaging helper verifies every part, reconstructs the same archive bytes in memory, and checks every capsule member, required replay dependency and the original summary. It performs no native or guest execution and works from a relocated checkout:

~~~sh
python3 -I -S -B tools/package_disk_init_production_exec_capture_v1.py --verify-index validation/native-disk-init-production-exec-capture-v1-20261228/archive-index.json
~~~

Add `--assemble-output /absolute/new-raw-evidence.tar.xz` to materialize a new complete file after verification. Existing outputs are never overwritten. The helper and part index are a packaging overlay outside the original capsule; the frozen native sources, observations, reader, summary and capsule bytes are unchanged. The complete-file commands below refer to an assembled file or to the retained acquisition copy.

This package preserves the final private HIA capture component, its real four-object provider graph, native host observations and strict saved replay. It does not replace default runtime101/102 or claim a guest exec transaction.

## Actual current-source calls

| Class | Calls | Provider boundary |
|---|---:|---|
| Main capture | 138 | HIA caller + real HIA planner/ownership + explicit C transport double |
| Existing vector consumer | 34 | Real HIA consumer of each successful captured window |
| Real four-HIA graph | 5 | Four early EINVAL refusals and one terminal host-IF EBUSY refusal |
| Protected children | 4 | Two full-output C-transport calls; two early-refusal receipts |
| Altered HIA implementations | 2 | Actual pointer-truncation and missing-NUL wrong implementations |
| Planner status controls | 8 | C refusal provider: four positive statuses map EIO, four negatives propagate |

The final native campaign exits 0 with 191 public entry calls. The main corpus records 2,537 C-transport invocations and compares 14,203,139 complete root/source-page bytes. Actual privileged physical-copy successes and guest executions are zero. The successful C transport observations receive no real-terminal-success credit.

The original syscall frame is preserved in full; classification uses only its low 32-bit syscall number. Actual user pointer words remain 64-bit throughout ownership admission. The private rebased window describes captured bytes, not a substituted source pointer.

See docs/disk-init-production-exec-capture-v1.md and the machine-readable ABI for layout, publication, errors, kernel ownership prerequisites and downstream integration boundaries.

## Saved reader

The saved reader checks every main case in order, complete inputs/outputs, resident guards, readonly source pages, transfer plan/event bytes, complete vector consumer roots, actual wrong-HIA controls, eight malformed-planner controls, all source/ELF identities and the original complete PTY observations. Fifteen in-memory saved-evidence alterations must be rejected.

Capture traversal and layout use a separately authored Python specification. The ownership provider uses its original oracle; the consumer uses its original independent stack model. The retained vector stack-disassembly certificate is identity-bound but not recomputed. The reader blocks native loading, subprocesses, fork/exec/spawn and mmap.

Two protected child calls have full saved outputs and resident padding. Two retain only completion/status receipts. Inaccessible guard bytes were never observed; replay does not execute the protection again. Original PTYs combine stdout and stderr, with no independent-empty-stderr claim.

Use a new replay result path:

~~~sh
python3 -I -S -B tests/replay_disk_init_production_exec_capture_v1.py --host-report /absolute/production-exec-capture-host-r3/report.json --acquisition /absolute/production-exec-capture-acquisition-r1.json --output /absolute/new-capture-replay.json
~~~

## Complete content-addressed retention

raw-evidence.tar.xz starts with manifest.json. Each logical file maps to an exact byte count, SHA-256 and original mode; each distinct payload appears once at blobs/<sha256>. Every member and every required replay dependency is checked on archive readback.

Original current and superseded native run trees, exact source snapshots, objects, complete compile/link streams, call traces, root payloads, acquisition records, replay attempts, runtime101 dependencies and compiler profiles are retained. Historical runs stay distinct and are not requalified against modified source. No original record is shortened or rewritten. Unrelated default102 guest campaigns are outside this package.

External system tools are represented by exact identities. Semantic replay requires the recorded base and matching original tool/source dependencies; do not rewrite receipts to substitute a different environment. Byte-level archive verification requires no compiler, subject library loading or guest:

~~~sh
python3 -I -S -B tools/retain_disk_init_production_exec_capture_v1.py --verify-archive validation/native-disk-init-production-exec-capture-v1-20261228/raw-evidence.tar.xz --summary validation/native-disk-init-production-exec-capture-v1-20261228/summary.json
~~~

A new evidence directory can be made from a completed saved replay:

~~~sh
python3 -I -S -B tools/retain_disk_init_production_exec_capture_v1.py --replay-report /absolute/completed-capture-replay.json --output /absolute/repo/validation/new-capture-evidence
~~~

The current component is private preparation. Pathname/image selection, live page replacement, return-frame publication and actual guest physical-copy qualification remain separate work. Runtime adoption and full Linux acceptance remain HOLD.
