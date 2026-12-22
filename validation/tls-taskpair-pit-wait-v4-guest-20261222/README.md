# Real wait4 blocking and retained-current TLS PIT evidence

The complete V4 fixed guest matrix passes on PC and Q35. A real parent
`wait4(-1, 0x40004100, 0, NULL)` enters the original native blocking-wait
provider. Subsequent timer interrupts retain the running child while preserving
the parent's blocked frame and both nonzero TLS owners. Default runtime
connection remains false; full-Linux acceptance remains **HOLD**.

The implementation, exact state transitions and reproduction prerequisites are
described in [the V4 guest document](../../docs/native-tls-taskpair-pit-wait-v4-guest-20261222.md).

## Qualified execution

| Evidence domain | Actual result |
| --- | --- |
| Positive boots | 8: four cases on each of PC and Q35 |
| Positive hardware PIT IRQs | 76 |
| Retained-current IRQ returns | 68 |
| IRQ task transfers | 0 |
| Positive warmup SYSCALL captures | 128 |
| Completed positive user syscall observations | 120: parent 7 and child 8 per boot |
| Actual positive blocking waits | 8 |
| Positive SET operations | 64 |
| Positive warmup root switches | 56: six yields and one blocking wait per boot |
| Deliberate defective boots | 4: skipped-schedule and pending-transfer controls on both boards |
| Control IRQs | 4, with zero positive return or task-transfer credit |
| Frozen guest source inputs | 341 files |
| Complete native subject | 21 objects, 336,446 linked subject text bytes |
| Typed graph | 11 objects, 57 ABI records, 21 typed calls |
| Images | 6 configurations, each with ELF64 and ELF32 forms |
| Ordinary admission gates | 6 actual compilations and evaluations |
| Subject objects compiled by this guest runner | 0; exact qualified prerequisite objects reused |
| Saved replay | 12 executions reread; zero new guest executions |

Each positive IRQ requires an unchanged transfer allocation and unchanged TLS
owners. The selected-frame gate returns the child's exact interrupted frame.
The positive IRQ path performs 68 authority captures and schedules, 76 hardware
collector calls, 76 selected-frame calls and 76 PIC acknowledgements. It performs
zero transfer observations, TLS restores, activations or CR3 switches during IRQs.

Both controls return the full-u64 encoding of `-11` before any user return. The
observer checks their complete partial states, then requires positive semantics
to reject them. The separate successful first-PC preflight has two retained
returns and three IRQs; it contributes no formal matrix credit.

## Independent proof and saved controls

The independent full-matrix review checks every frozen/current source, every
actual wait4 argument and the native RUNNING-to-BLOCKED transition, all twelve
complete captures and CPU traces, and parent-frame/owner lifetime through every
IRQ. It reconstructs all 21 objects in both forms of every image, for **252
complete object bindings**, including declared rel32 calls and native metadata.
It also verifies all allocated assembler bytes and ELF loadable bytes.

All **41 targeted saved-snapshot mutations** are refused. These cover the wait
arguments, provider request and disposition, pending status address, blocked
frame, retained transfer/owner state, raw frame, user probe and reserved bytes.
The review invokes no compiler, native subject or new guest.

The additive producer checker preserves the original verifier and additionally
requires exact typed-role order and raw-terminal selection from the five
qualified producer reports. Its V4 saved result passes all six images and 126
object selections. Three V4 saved composition mutations are refused: typed-role
order, raw-terminal order and detached identity. The retained original receipt
also contains three earlier V3 mutations; those add no V4 credit.

Review report identity:

```text
build/tls-taskpair-pit-wait-v4-independent-full-matrix-review-637657.json
bytes: 37941
sha256: 73b6dfb77dbd6ca9a2a9e297c5bd9a16beb6d81a169a04c7bdfa98e1e0e57ac7
```

## Complete retained archive

`native-guest-raw.tar.xz` contains **5,277 complete files** with **129,209,482
uncompressed payload bytes**, compressed to **4,153,904 bytes**. Every member was
read back and checked for exact size, SHA-256 and mode. No raw payload was
discarded or shortened.

```text
sha256: b02b9b5497a9619859f0bfc03913c4f5e07e01318ce1c7eef56a7b8f45528deb
git blob sha1: db47e86fa9da7123f3e2b973d7fbf468de40517e
```

The archive contains these complete bounded directories:

| Archive group | Retained material |
| --- | --- |
| `formal/guest-r1` | Original report, all twelve frame captures/CPU traces/process records, six images and admission gates, original frozen input copies |
| `prerequisites/authority-pit-v3-r2` and `prerequisites/transfer-pit-v3-r2` | Complete qualified additive native producer outputs |
| `prerequisites/zero-tls-pit-guest-r4` | Complete earlier IRQ/PIC/PIT terminal qualification |
| `prerequisites/tls-chain` | Twelve complete directly/transitively referenced TLS graph and architectural-terminal build directories |
| `history/first-pc-preflight-r1` | Successful first-PC preflight, outside formal totals |
| `reviews` | Independent review report, complete review program, stdout and stderr |
| `delivery/make-and-controls` | Source and saved Make logs, exact command metadata, complete dry run, producer saved receipt and original two-matrix mutation receipt |
| `delivery/sources` | Seven exact newly published implementation/Make/document source files |
| `delivery/shared-dependencies` | Exact previously published common producer checker |
| `delivery/package-script.py` | Inventory, lossless compression and complete readback program |

`archive-members.json` maps every archive member to its original absolute path,
size, hash and mode. `archive-readback.json` records the complete successful
readback. `summary.json` keeps formal positives, controls, saved verification and
the first preflight separate. `source-manifest.json` retains the original 341
guest input identities and frozen copy identities, with delivery-only files in
a separate section. No new delivery file is retroactively added to a frozen
source report.

The original report is preserved byte-for-byte:

```text
/tmp/heptakernel-tls-taskpair-pit-wait-v4-guest-637657-r1/report.json
bytes: 1007875
sha256: 0cfcaa4104aa84a5e180e2c2efe6c502db6cb677cb7e7a9a09d466b627faa0cf
```

Compiler installations, QEMU and system tools remain external qualified
prerequisites. Their original paths and identities are retained in the original
reports. Archive extraction does not rewrite provenance or weaken the original
source, producer, image or saved verification gates.

## Reproduction entry points

Use the five explicit producer reports and locked QEMU paths described in the
[guest document](../../docs/native-tls-taskpair-pit-wait-v4-guest-20261222.md#deterministic-derivation-and-reproduction)
with a fresh output directory. The complete Make target forwards no case or
board subset and orders source checks, all twelve executions and saved proof
even when invoked with `make -j`.

The actual saved delivery command was:

```sh
make -f tools/tls_taskpair_pit_wait_v4_guest.mk verify-tls-taskpair-pit-wait-v4-guest-saved \
  TLS_PIT_WAIT_GUEST_REPORT=/tmp/heptakernel-tls-taskpair-pit-wait-v4-guest-637657-r1/report.json \
  TLS_PIT_WAIT_GUEST_BINDING_RECEIPT=/tmp/heptakernel-tls-pit-wait-v4-delivery-637657-r1/producer-binding.json
```

That target calls the common producer checker once. The checker calls the
unchanged original saved verifier internally. It produced PASS for twelve
saved executions, 341 inputs and zero new executions. Source checks also pass
the deterministic fixture derivation, the three inherited HIA author checks
and eight IRQ compiler source tests. The complete campaign dry run verifies
all five report arguments and both QEMU arguments without creating an output
directory or executing another guest.

Child exit, wait completion/wake/reap, physical resource reclamation, general
task leases and default runtime adoption remain subsequent integration work.
