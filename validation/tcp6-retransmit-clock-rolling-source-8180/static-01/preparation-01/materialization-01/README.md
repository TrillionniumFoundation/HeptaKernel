# Fixed source staging for the rolling-clock preparation program

Fifteen ordinary data files are now present under `/tmp/heptakernel-8180-tcp6-rolling-clock-preparation-r-01`: the 13 future copied inputs (470,700 bytes), preparation source (17,689 bytes), and plan (10,023 bytes). Their total is 498,412 bytes.

The original location observation returned `9d76bf` / exit 0 and showed both prospective roots absent. The exclusive initializer `8ff230` / exit 0 created a fresh 0700 control tree and exactly 15 empty single-link 0600 files. A single `apply_patch` data copy inserted the full fixed payload; its raw return was an empty object. The independent read-only readback `05584b` / exit 0 then read every file twice, recomputed full byte count/SHA-256/Git blob identity, and checked stable metadata, exact inventory, modes and nonsymlink paths. All 15 complete before/after receipts agree. Four required preparation/destination paths remained absent.

The complete patch, original invocation arguments, raw tool returns, and complete readback are retained. Staging tool output was captured by the executor; it was not split into separately named stdout/stderr files, and no session identifier was invented. There were no failed or unknown staging results.

The preparation source remains `4e899cbaa0233d3616edfd02b948a0163eba390c` with plan `cd80cdf1efbc9d22b1b38b9400e620ecc2d320b0`. Neither has been invoked. Node syntax and rolling-checker calls also remain zero. The four host identities and destination copies are for the separately gated preparation program to observe. This packet establishes source staging, not a preparation or clock-checker success.
