# TLS runtime source-closure diagnosis and candidate repair

## Observed failure

The immutable full98 runtime report has 36,917,506 bytes and SHA256
490d9014f4bc47ff223a21a703ec0de04fc1ea11b883b8d5da88091156c8953a.
Its native graph contains 103 objects and 39 calls. The original complete build
and a later independent verification returned successfully. That result does
not imply successful execution of the original 99-target matrix.

After restoring the exact original Python executable in a private bwrap
namespace, the TLS SET guest target, TLS frame binding target and syscall
stack target all failed before their substantive checks at the equality
assertion in disk_init_tls_frame_runtime_build_support.py. Their original
reports and stderr were retained. No TLS guest pass is claimed.

A read-only import-context probe observed:

* Direct builder import: recorded source_inputs has 521 entries; recomputed
  source_inputs has 521 entries; all keys and complete identity rows agree.
* Importing test_disk_init_tls_frame_runtime_binding.py without running its
  main function: recomputed source_inputs has 523 entries. No existing identity
  row changes and no recorded entry disappears.
* The two added entries are test_disk_init_boot_observe_runtime_binding.py
  (37661 bytes, SHA256 3458cba0dd06b90937d034d2a4cce82389cb97df08055bb99e0809f00a43bbe0)
  and test_disk_init_stop_start_runtime_binding.py
  (28487 bytes, SHA256 30f4b901f9026343335f4f26dcb05603ce52a1daa730d9d39bbfefad9ff45f20).
* Both cases resolve the runtime and native wrapper to the same frozen
  work98-runtime root. The restored Python executable has SHA256
  6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410.

This was an import-only diagnostic. A real __main__ test entry can also
contribute its own file to the global module collection. The two added
helpers must not be described as the exhaustive difference for every actual
test entry. The TLS SET import-only probe failed because its diagnostic
search path did not reproduce a direct script invocation; its original
failure is retained in the same raw stdout.

## Cause

Inherited component source_paths functions enumerate tuple(sys.modules.values())
and include every loaded Python file under ROOT. The exact functions were
observed in exec_prepare, memory_start, memory_admit, exec_start, stack_start,
context_start and pages_start build support. Therefore this function depends
on which test has imported the builder.

The preceding boot-observe runtime wrapper merges its verified predecessor
report, verified component report and own_source_paths. The TLS frame wrapper
and the subsequent GET wrapper instead called the full, process-dependent
source_paths in both build and verify. Equality then rejected a valid retained
build when a different entry point imported extra checker modules.

## Candidate repair

The two candidate wrappers merge the same three explicitly verified sources:
the predecessor report, the component report, and the wrapper's own declared
files. Their public source_paths functions remain available for broader
source discovery. GET gains own_source_paths for its wrapper and documentation.

The complete ASTs of all 69 frame-wrapper assertions and 55 GET-wrapper
assertions are unchanged. All predecessor and component verification,
receipt comparison, source-byte checks, frozen-input checks, native object
checks, linkage and metadata checks remain in place. No old report, original
source tree, assertion, source hash, or test result was modified.

The repair files are:
* frame: Git blob 6b1c465adfd38c722e116832ba3bb32028053f0a
* GET: Git blob 5b0dc677ee57c67588eaf6ceddea90ed10b943fc
* patch: Git blob 9fb88741a6e820585ef19ccf8eb5c56584854125
* static review: Git blob 593d4257cf5644ccd869d136d0eebca91c97365d
* original context probe stdout: Git blob 09e581fe1c2014419a834f7dc625a8a717afa47f

## Validation boundary

Both candidate files parse and compile as Python and passed the assertion-AST
preservation audit. They have not been used to qualify a new complete native
runtime or a guest campaign in this observation.

A separate read-only probe was submitted to compare all 521 original recorded
entries against predecessor(503) + component(234) + own(3), including complete
identity rows. Its durable job 1a284dcfadb-774e-2960 was launch_unknown, and
subsequent SSH reads timed out. Its result remains UNOBSERVED. The three counts
are overlapping sets and must not be added arithmetically. No equality PASS is
claimed without the actual result.

Full Linux acceptance remains HOLD.
