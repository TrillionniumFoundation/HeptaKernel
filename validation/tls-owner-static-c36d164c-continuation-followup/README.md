# TLS continuation import and source-preflight follow-up

Status: **SOURCE REVIEWED, NOT EXECUTED**. The original unexecuted candidate is 71788dabefdd7aff88dbd53f931d9c3642e9bbdb; the cancelled source/run remain c36d164c / 49480606898.

## Concrete correction

CPython v3.13.5 can issue os.posix_spawn inside an already admitted Popen. The first audit hook rejected that legitimate observer path. The successor admits exactly one matching spawn while the same standard-library Popen frame is still active, in the same thread, with identical executable, argv, environment and direct spawn child frame. Stale, repeated or changed launches remain rejected. No ctypes or executable allowlist relaxation is introduced.

## Complete source review

The source inventory binds 229 complete original project Python files (3828685 bytes) and their import edges. Module initializers and default parameter expressions were reviewed without importing them. The standard ctypes path was checked against six exact upstream CPython sources. Their identities and relevant conclusions are in source-review.json. Actual Debian package/import behavior remains a future pinned-job obligation.

The root agent fully read the original 40355-member ZIP inventory. It contains no explicit directory entries; all 20 files outside the restored build prefix are tracked original project files. The unchanged restore function compares those bytes against the original checkout. This agent independently compared the 20 paths against the pinned original upload declaration; it did not decode the original ZIP itself.

## First-job source preflight

The first existing coordinator shell block now invokes a dedicated preflight first. It parses 231 full Python files (two new plus 229 original) and all 12 complete saved shell bodies with bash -n. It imports no original module, executes no shell body and grants no static qualification. Full source copies, parse outcomes, twelve command records/stdout/stderr and readback are preserved by always() uploads. The workflow still has exactly 12 run blocks.

No Python AST, Bash parser, compiler, gate, subject or guest was run during this authoring turn. No Git ref moved. The original 103 objects, 31 historical gate observations, four complete static passes, four capacities, multiplier 3 and reserve 4096 remain required. The original cancelled BUILDING report stays byte-identical.

## Evidence

- source-review.json: exact primary identities, correction, unchanged whole functions and full inverse reconstruction of runner/workflow.
- import-source-inventory.json: compact pinned input identities used by source preflight.
- import-source-graph.json: full source identities and lexical import/initializer review.

Only the future actual four-phase continuation can qualify the full static result. Parsing alone does not.


## Later import-scope correction

The combined 229-file inventory contains 228 original runtime/native source members and one original-PREPARED-producer-only file. The erroneous all-229 membership statement is corrected in source-review.json while preserving its historical ccc7431 candidate identities and spawn-pairing reconstruction.

Further review also found that the executing continuation __main__ file would be collected from its author directory beneath the old project root. The successor runs a complete Git-bound, byte-identical copy from a fixed outside-root path without changing __file__. It separately records actual use of the one producer-only module, then restores only that module's original absence before unchanged runtime checks. The old 574-entry reports and source_paths bodies are intact.

The complete successor review is in ../tls-owner-static-c36d164c-producer-import-scope/. Upstream CPython v3.13.5 passes env=None unchanged to the os.posix_spawn audit event. A contrary later inference was withdrawn; the reviewed environment pairing remains unchanged. No parsing, original import, native or guest execution occurred during this correction.
