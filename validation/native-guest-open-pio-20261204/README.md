# Dynamic-owner positional I/O execution receipt

## Accepted source

- Remote source commit: `6ba8156b74b20c8b847893cb315109842c7c931a`
- Equivalent local source commit: `5720456df7fb548626a45dc9655bbbf09da503be`
- Exact common source tree: `57f69bdd7cc380f312ae000e33e565ac943e27eb`
- Branch: `work/hia-open-recovery-20261204`
- Positive image SHA256: `1458a63a878f22895f2671a79b2c0b14d77042025aaa5206e1cbf7a0b1e3f697`

The run used an isolated `git archive` of the local source commit, with no
source overlays. `source-snapshot.json` records the archive digest, precise
source and tool locations, targets, and retained-file hashes. Every recorded
observer, fixture, native source, object, and image hash was checked again
after execution, including comparison to the committed source bytes.

## Results

| Gate | Observed result |
| --- | --- |
| Dynamic owner native positional campaign | 661 checks passed: 347 mixed operations, 212 boundaries/exhaustion, 92 refusal/stale-plan, 10 protected-memory |
| Dynamic owner native mutation controls | Nine compiled mutants rejected; includes omitted sparse-gap clearing over nonzero backing bytes |
| Dynamic owner actual CPL3 | 30/30 PC/Q35 executions passed their exact positive/negative observations |
| Actual user syscall sites | 94 per image; genuine `SYSCALL` bytes and return addresses verified |
| Whole native objects | 31 per image, byte-identical through symbol renaming, linking, and Multiboot conversion |
| Dynamic owner Linux oracle | 77 matching raw syscall calls; all live cursors, CLOEXEC, access/append flags and both files checked after every call |
| Independent Linux append probes | 16 `pwrite64` probes and eight bad-fd/offset error-order probes passed |
| Existing open-owner native regression | 586 checks and eight compiled mutation controls passed |
| Existing open-owner actual CPL3 regression | 28/28 PC/Q35 executions passed |

The positive positional image admits 94 frames, reports 14 unchanged-state
refusals, and ends at actual CPL3 `UD2` address `0x40a5fe` with exit 45.
Every negative image has an exact earlier frame, refusal count, and actual
CPL3 `UD2` address `0x40a600` with exit 35. The report does not accept an
arbitrary crash as a successful negative control.

Both positional operations retain every FD/OFD byte. A positive `pwrite64`
publishes only the canonical inode bytes, size, and inode epoch; a positive
`pread64` changes only the admitted user bytes. Protected-memory checks make
the FD/OFD storage read-only even for successful positional writes.

The Linux probe confirms that `O_APPEND` causes a valid `pwrite64` to use
current EOF while retaining the OFD cursor. Negative or overflowing raw
offsets remain rejected. The independent-open and alias interleavings are
part of the actual guest sequence, not a host-only calculation.

## Limits

Seventeen guest calls are explicitly excluded from Linux parity: two
cross-window user spans and the 15-call bounded 4096-byte-capacity campaign.
These are checked against the bounded contract and real guest behavior.
The namespace remains two immutable flat names with open-existing flags;
exclusive, disjoint and fault-free ownership remains a precondition.

The code still contains non-HIA privilege wiring and observation. No claim
of a complete Linux rewrite, SMP locking, blocking fault rollback, dynamic
namespace creation/truncation/unlink, or whole-Linux acceptance is made.
Full Linux acceptance remains `HOLD`.

## External CI

The dedicated source-head run
[47344970183](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/47344970183)
completed successfully. Job `145082147571` passed compiler reproduction,
all four make targets, and artifact upload. The independently retrieved
job log contains all 58 actual CPL3 execution observations and both native
campaign summaries. Every one of its 15 positional and 14 original-open
image SHA256 values equals the corresponding isolated local image hash.

`ci-execution.json` records the job/step outcomes, all 29 image comparisons,
all 58 observed boot lines, and the decoded log hash. `ci-job.log` retains
that exact downloaded text. The uploaded artifact is
[15847567267](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/47344970183/artifacts/15847567267),
named `guest-open-pio-6ba8156b74b20c8b847893cb315109842c7c931a`, with digest
`sha256:019db133b5ab98ecc451bb65931d41cac30f94208de2124f4a0d2d2121d6fc6f`.
It contains the reports, native objects, guest images, serial logs and
hardware traces from the external execution.
