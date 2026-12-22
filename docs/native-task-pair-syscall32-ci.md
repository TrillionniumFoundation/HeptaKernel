# Complete syscall32 task-pair CI

The additive workflow `native-task-pair-syscall32.yml` executes the complete
syscall32 component and normal PC/Q35 fixture. Original builders, the original
normal-pair workflow and the fourteen published guest files remain unchanged.

Adding this workflow is not a remote CI PASS. Its final receipt is authoritative
only after a successful run at the recorded GitHub commit, run ID and attempt.
Source checks and synthetic tests grant no native-call or guest-execution credit.

## Preserved inputs and checks

Install, source materialization and all five compiler bootstrap commands match
`native-task-pair-normal.yml`. Core source remains
`f33d8da316de8fdf27b504371f1a5310997ff548`; kernel source remains
`565ee9bb13c06e6aaf748611747617379b76c4c2`. Checkout action pin, Debian trixie,
exact QEMU 10.0.13 packages, SeaBIOS/IPXE versions and QEMU executable SHA-256 are
unchanged. The complete qualified emulator archive and its two paused machine
checks are retained. Paused checks grant zero boots.

The ordinary graph retains three objects, twelve ABI records, four relocations
and capacity 24. Raw-wait and terminal objects retain their original identities.
All three objects have two identical empty-PATH compiles, complete linked
text/metadata binding and the original standalone stack proof.

Sixteen images reuse those three objects and include sixteen Core bootstrap
objects. All 32 Core compilation outputs and all four final-image stack proofs
are verified. Reservations remain 65,536 bytes for boot, 16,384 for fault and
262,144 each for syscall and IRQ. Required capacity remains three times the
measured peak plus 4,096 bytes. The larger job budget accommodates the additional
matrix; individual guest timeouts and stack policy are unchanged.

## Required campaign counts

| Stage | Complete source inputs | Required result |
| --- | ---: | --- |
| Native producer | 188 | Three objects; zero subject executions |
| Host campaign | 190 | 205 scenarios; 710 attempted, completed, raw-observed and verified calls |
| Image producer | 233 | Sixteen images; nineteen native objects per image |
| Prepared models | 233 | Sixteen models; 120 modeled owner entries; zero executions |
| Actual guests | 233 | PC 16 + Q35 16; 240 owner entries; 112 syscall returns |

Host qualification requires 1,325 retained allocations and 685 actual root
reuses. Its call distribution is 205 init, 120 PIT capture and 385 syscall
entries. Host calls are kept separate from guest owner entries.

Guest totals must equal 32 init, 32 PIT and 176 syscall entries, 208 trace rows,
5,701,632 compared trace bytes, 40,960 final authority bytes, 786,432 parent/child
bytes and 128 status-copyout bytes. Sixteen blocked parent continuations are
restored and 32 bounded child executions terminate.

Original TR parser, UTF-8 custody, RF model and QMP checks are retained. Host
and guest campaigns receive separate saved-data replays; the final receipt
independently invokes original verifiers again. Replays grant zero new subject
calls, compiler invocations and guest executions.

## Qualification boundaries

`tools/qualify_task_pair_syscall32_ci.py` has three explicit phases:

- `preflight` verifies native, host, image, source preparation, model, parser and
  QMP receipts before any guest. It grants no runtime credit.
- `final` requires every mandatory GitHub step to have successful outcome and
  conclusion. It binds the same run, commit, attempt, helper, preflight, emulator
  archive and input reports, then rereads all evidence.
- `check-saved` verifies saved native, host, image and guest reports locally.
  Success is `SAVED_EVIDENCE_PASS` and `ci_qualified` stays false. It does not
  replace the complete GitHub preflight or emulator archive checks.

Each original verifier is imported in a fresh process at its recorded producer
path. Module origin and canonical `ROOT` are checked without assigning to it.
Historical producer roots remain distinct source domains. Copied reports with
missing canonical paths are rejected; a path rewrite is not a restoration.
Qualification output must stay outside every input evidence directory so that
new verifier logs cannot change a frozen artifact inventory.

The final receipt is attempted even after earlier failure. It begins as `FAIL`
and retains available report identities and explicitly unverified partial
counts. Unknown partial owner totals stay unknown. Only complete successful
qualification changes it to `PASS`. The always-running artifact step preserves
complete compiler, native, host, image, preflight and guest outputs, source
snapshots, logs and the final receipt on both success and failure.

Only the bounded task-pair fixture can become qualified. Default wait4, general
runtime, fork, resource reclamation and general scheduling stay unqualified.
Full Linux acceptance remains `HOLD`.

## Lightweight local verification

Run `python3 -I -S -B tests/test_task_pair_syscall32_ci.py` to test synthetic
acceptance/rejection boundaries, exact original workflow blob, pins, unchanged
bootstrap commands, mandatory step ordering and shell syntax. These tests run no
compiler, native subject or guest.

This implementation was reconstructed as a new version on the existing Linux
host after the disposable cloud filesystem was lost. That does not restore old
canonical report paths. Previously published host and guest evidence retains
its own receipts; this change claims no additional historical report readback.
