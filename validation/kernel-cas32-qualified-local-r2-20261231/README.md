# CAS32 provider: complete qualified local r2

The independent `hepta.hia.program.kcas32.v1` provider completed its first passing native qualification using the frozen corrected qualifier from commit `0ab3ddae4395cb343eb89e60e0d5ce12368f4b46`. The original [qualification.json](qualification.json) remains byte identical to the executed report.

| Variant | Observer exit | Saved reader result | Actual returned CAS32 calls |
| --- | ---: | --- | ---: |
| Correct generated primitive | 0 | PASS | 8,528 |
| Missing zero extension | 1 | CONTROL_REJECTED_PASS | 6 |
| Missing alignment guard | 1 | CONTROL_REJECTED_PASS | 337 |

The two incorrect objects retain their original failing process exits and raw observations. Total observed returns are 8,871. The qualification started and completed 42 HIA compiler processes, including the required refusal cases, three C links and three native observer processes. Guest executions are zero.

## Qualified artifact identities

- Compiler: 875,055 bytes, SHA-256 `cf241525bbb6aee70e9ed0bd51efaed133abae8df6c412a2418b23ad1ff27c05`.
- Authored candidate: 596,554 bytes, SHA-256 `121752507df5cf33147fd655b12e167c8ecaae79ce9b53d52c415b351a9e338a`.
- Fixed-point raw image: 874,565 bytes, SHA-256 `4ff093b723846b8515dbe20029231b05d7ef87551b5a99cbdfd3532bf97e98fb`.
- Qualification report: 116,876 bytes, SHA-256 `28c591f7e81a72615fb629f32099f9376557676a047623236411fd3fb0deaad7`.
- Provider inventory: 467,389 bytes, SHA-256 `95f7dd75eb770fe5f8e3534757b530d252f99702ae4fee602f1421a419ef8214`.

The original qualified kernel seed was admitted from retained original evidence; it was not bootstrapped again. The three CAS32 compiler generations and their raw images reached the required fixed points. The complete qualification also retained CAS64 and legacy output comparisons, 26 invalid-source refusals, old-seed refusal of the new profile, the oversized-source refusal, full fixed-probe assembly/disassembly checks, and the two actual erroneous-machine controls.

## Complete archive

[archive-parts.json](archive-parts.json) binds all 25 binary pieces in ordinal order. Concatenating their exact bytes reconstructs `complete-attempt.tar.xz`: 1,222,560 bytes, SHA-256 `2130039eb9d0876d1e79fb5f41ddf7e50df97365c6dc3c30813b22839c805630`.

The archive retains 1,852 regular files and 90 directories, with 34,877,794 uncompressed file bytes. [archive-index.json](archive-index.json) binds every member's bytes, Git hash and exact mode. Retention readback checked every member. The archive includes the complete provider, original seed evidence, all source inputs and pinned upstream imports, compiler inputs and outputs, complete linked observers, raw records, process streams and terminal records. It does not depend on a future CI artifact download.

[pure-admission.json](pure-admission.json) records a fresh call of the frozen provider validator against this complete provider. It rechecked the command chain and all three saved native outcomes with zero new compiler or native invocations. The separately retained r1 attempt remains FAIL in [its original publication](../kernel-cas32-local-attempt-r1-20261231/README.md); r2 does not rewrite that history.

## Scope

This qualification establishes the isolated provider's finite x86-64 CAS32 contract: a genuine four-byte locked operation, zero-extended results and an alignment trap before memory access, on live owned writable coherent RAM. The 23-interface atomic32 component must pass its own build and original-Linux-C comparisons. Refcount, runtime integration, guest execution, raw-pointer lifetime proof and general LKMM equivalence remain separate gates. The existing default kernel compiler lock is unchanged; full Linux acceptance remains HOLD.
