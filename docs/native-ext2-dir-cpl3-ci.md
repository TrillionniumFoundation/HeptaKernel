# Independent ext2 directory CPL3 CI

This additive workflow reproduces the frozen, eight-case directory count-budget CPL3 campaign on PC and Q35. It leaves the owner CI job, HIA sources, compiler locks, original eight CPL3 files, and their previous reports unchanged. It uses the original 8 MiB block snapshot. The separate 64 MiB snapshot and lease/adoption candidates are outside this job.

## Pipeline

Seven original producers run in fresh Python `-I -S -B` processes: Core, Kernel, Views, Subviews, Disjoint, User-view and Capture. Core authoring is fixed at `f33d8da316de8fdf27b504371f1a5310997ff548`; Kernel authoring at `565ee9bb13c06e6aaf748611747617379b76c4c2`. Capture receives the Kernel checkout and Kernel compiler directory. The original qualifiers and release locks remain mandatory; no candidate or qualification-only switches are used. Scalar is a transitive source dependency where declared, not a separate bootstrap stage.

The generic preparation CLI makes ten fresh terminal compilations. The existing graph CLI makes twenty-four provider/caller compilations and admits fifteen objects including those terminals. The existing runner executes all eight default cases on both default boards, followed by its saved verifier. These are planned CI operations; earlier local executions are not added to the new job's counters.

## Exact retained programs

The 51,199-byte fixture is the complete original owner workflow Git blob `df9cbf56c63bc0ce3532bf47bef5b031accaf3ab`. The new helper pins that entire Git object, checks every retained step, and reverses each complete logger, QEMU restoration, source readback and archive program to its original bytes. Allowed changes are the new output/check-out paths and CI-specific schema/artifact names. The source capture retains its complete same-buffer snapshot loop, host identities, three immutable Git heads/trees and final source readback; only its explicit input union and contract record are extended for the actual CPL3 producers and consumers. An added private mode-0700 TMPDIR is passed to subsequent isolated stages.

QEMU recovery verifies all 1,503 payload files and the original manifest in the 24,656,740-byte capsule before extracting exactly 171 runtime files. The existing QEMU qualifier, complete runtime readback, version probe and two paused-CPU board probes are retained. A system QEMU binary cannot substitute for this capsule. Paused probes count as zero guest executions.

Each command retains argv, timing, exit status and complete stdout/stderr. Nonzero exits and GNU timeout remain failures. Final archival runs even after a failed stage, verifies every byte, mode, directory and permitted relative symlink, and rereads the live inventory. The fallback upload retains the complete raw partial tree when archive verification fails. An archive PASS establishes storage integrity and cannot change any original command outcome.

## Validation scope

The helper's smoke campaign executes real small-file success, nonzero, timeout, archive and refusal controls. Those controls are not kernel/native/guest qualification. The full capsule restoration is exercised separately with the actual published bytes. A hosted cold run is required before claiming that the new CI pipeline passes; creating or reviewing this workflow is not a hosted execution. The original default runtime is unchanged.
