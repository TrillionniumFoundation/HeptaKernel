# FIONREAD common-route and actual guest evidence, 2026-12-10

Final native qualification is PASS for the bounded regular-file operation; full
Linux acceptance remains HOLD. `summary.json` records exact counts and identities.
`host-report.json.gz` and `guest-report.json.gz` preserve the complete final reports.
`commands.json` records the final command lines and working directory.

`complete-evidence.tar.xz` contains the exact frozen source closures, reviewable
candidate patch, every retained output file from host attempts 1–6, guest attempts
1–4, and the initial typed link attempt. This includes original/changed HIA control
sources, empty-PATH compilation records, native objects and linked images, full
root observations, independent model bytes, Linux receipts, QEMU process commands,
serial logs, raw register frames, four-stage observations, and exception traces.
Compiler installations themselves are external pinned inputs, identified by the
reports and repository locks. Nothing in this archive changes those locks.

Every archived member was read back and its size, mode, and SHA-256 compared with
`complete-evidence-manifest.json.gz`. Original absolute paths in reports are
provenance; the archive stores those runs under `runs/host-rN` and `runs/guest-rN`.
Unpack the archive into a private directory before inspecting or reproducing it.

## Earlier attempts remain distinguishable

Host r1 incorrectly reused the standalone unsupported-syscall expectation for
syscalls that the common dispatcher already implements. Host r2 incorrectly
required the private metadata reply to remain unchanged for a non-FIONREAD metadata
call. The production native implementation was correct in both cases. Host r3
passed after correcting those oracle scopes. Host r4 narrowed one report label to
FIONREAD-specific tail preservation. Host r5 added an imported-source freeze; host
r6 expanded it to all native vector sources, helper templates, adapter sources,
compiler-profile inputs, and locked reference inputs, then re-ran the entire
campaign. Only host r6 is the final source-closure qualification. Early host script
revisions were not separately frozen; their raw reports and compiled artifacts are
retained, while the final host script and its complete dependency closure are
preserved byte for byte.

Guest r1 was correctly refused before execution because the QEMU launcher lacked
an explicit actual-ELF identity. Guest r2 exposed truncation of high-bit constants
in the derived test assembly; the source fixture was corrected to emit full-width
arguments. Guest r3 passed both positive guest runs and Linux, but its control
checker incorrectly compared the later user fault RAX to the immediate syscall
return. The existing user register checker deliberately loads the stack guard
into RAX before the new byte check. Guest r4 requires both the correct selected
return and exact subsequent user state, then passes both positive runs and detects
the incorrectly compiled provider on both pc and q35. No provider semantics were
weakened to obtain a passing result.

The final source bodies match between the host and guest campaigns. Their frozen
harness input sets differ because they exercise different paths. The independent
regression batch over pre-existing guest suites is maintained separately.

## Counter and source precision

Each positive guest has 20 ioctl calls in the FIONREAD scenario: 18 have the
FIONREAD command after low-32 normalization, and 2 deliberately combine an invalid
fd with an unknown command to verify EBADF precedence. Across both positive runs
that is 40 scenario ioctl calls, 36 FIONREAD-command calls, and 4 descriptor-order
checks. Each identical ELF performs 11 successful written-int comparisons.
The report field `query_calls` counts all scenario ioctl calls.

`summary.json` also records both raw report hashes, exact native and harness
source identities, and the preimage hashes for the two changed production files.
The complete source closures, rather than an inferred current branch name, bind
these executions. The independently completed legacy regression batch passes all
11 guest suites (68 observations) plus the host preadv2 campaign (31,650 cases,
52 protected probes, 17 controls); its raw evidence is preserved separately.

## Retained archive parts

The exact complete archive is retained as five parts no larger than 2 MiB.
`archive-parts.json` binds each part and the unchanged concatenated archive.
Run `python3 validation/native-vfs-fionread-integration-20261210/verify_evidence.py`
to verify every member independently without the original temporary directories.
