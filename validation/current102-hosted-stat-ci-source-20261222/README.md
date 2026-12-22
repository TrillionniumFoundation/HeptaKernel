# Current102 hosted cold campaign: source admission

This package qualifies the new CI orchestration source only. The recorded local run passed 17 tests on Python 3.12.16. It executed tiny Python process fixtures and structural report fixtures. It invoked no HIA compiler, no complete image verifier, no native kernel code and no guest.

## New entry

The workflow is triggered by workflow_dispatch or changes to its own workflow, helper or test file. Other main-branch updates do not restart this long campaign. Concurrency does not cancel a running campaign. It uses an existing ubuntu-24.04 runner with a Debian trixie container.

The job installs the repository's existing signed Debian snapshot and exact QEMU 10.0.13 package versions. The original archive_qualified_qemu.py captures and verifies the launcher, ELF interpreter, libraries, modules, firmware and original binary pin; PC and Q35 paused initialization executes no guest. Passing the system binary as a substitute launcher is not supported.

Thirteen original released compiler profiles are cold-bootstrapped in dependency order. No candidate or qualification-only option is present. Core and borrowed-view descendants use the f33d8da316de8fdf27b504371f1a5310997ff548 source; kernel, capture, user-frame and IRQ profiles use 565ee9bb13c06e6aaf748611747617379b76c4c2. Each produced binary is compared with its existing released lock. The original producer CLIs perform the real qualification checks.

A fresh cold-cache directory then runs the unchanged ensure_disk_init_getcwd_owned_current.py. Its four original isolated stages must complete: source build, saved source verification, transport build and saved transport verification. The helper checks the actual single revision, full child inventory, exact image/transport receipt binding and both actual ELF bytes.

The original consumer runs metadata (four guests), its complete saved verification, owned-paths (four guests), and its complete saved verification, in that order. Each real consumer performs its original full prerequisite and final checks. Expected completed totals are 268 syscalls, 268 returns and 160 metadata calls. These are the planned acceptance counts, not execution results from this source package. The hosted campaign must supply its own original logs and reports before any guest credit is granted.

All native runtime sources are rebuilt from the actual workflow checkout. No prior native101 report, image, tool archive or failed local cache is imported. The helper records the actual checkout commit rather than pinning the kernel to an older main SHA.

## Failure handling and retained artifacts

Each child has its exact argv, cwd, timestamps, exit status and complete stdout/stderr. Timeout requests SIGINT first so nested CLI owners can clean up; the existing protected process-group helper then terminates and reaps the owned group. The original child exit and timeout classification are both retained. Process groups are not an operating-system containment mechanism for independently detached sessions.

The helper has a 294-minute total budget within a 300-minute workflow step. The job reserves separate time for archival under its 360-minute limit. The always-run pack step retains actual PASS, FAIL or incomplete status without relabeling it. It rereads every file hash and length, directory, permission mode and internal relative symlink. Raw partial files are uploaded separately if complete archival fails. A hard runner loss can still prevent final upload; no completed archive is claimed without its readback receipt.

A failed consumer's case_attempts is recorded separately from observed completed results. It is never turned into an invented guest count. Saved replay explicitly requires zero new guest and compiler executions.

## Local evidence

The exact command, interpreter identity, before/after source identities, original stdout and stderr are in tests/. The 17 tests cover all original producer parser interfaces, lock source roots, real nonzero-child streams, real timeout cleanup, a completed leader with a background child, exhausted budgets, the four cache stages, changed ELF bytes, mismatched transport, reused revision refusal, exact profile counts, saved replay binding, malformed partial reports and archive identity/modes/links.

The workflow was parsed with PyYAML BaseLoader; all five shell steps passed bash -n and its inline Python passed ast.parse. The original 29 supporting files used by the source tests match their c850087e0499eac2728ee85d16b82c882310b23d Git blob identities. The final CI job still uses the actual published checkout, including subsequent native source changes. The independent ABI reviewer checked the 13 actual producer interfaces and source roots without running qualification.

This archive is a source-review deliverable. Full Linux acceptance remains HOLD, and new hosted guest executions remain zero until the new workflow actually runs and passes.
