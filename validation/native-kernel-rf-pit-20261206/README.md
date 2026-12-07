# Native RF-preserving external IRQ0 qualification

Status: **PASS for the stated PIC/PIT component; full Linux acceptance HOLD**.

The final source-frozen campaign ran 18 scenarios on both PC and Q35, for
36 actual executions, with 74 hardware IRQ0 deliveries. The native dispatcher
was compiled twice with an empty PATH, as were the three controlled incorrect
dispatcher sources and all linked HIA prerequisites. Seven malformed
profile/type/effect variants were refused. The existing RF compiler lock,
overlay, original kernel profile and Core profile were not changed.

The positive images execute native PIC/PIT setup and IDT activation, actual
device-triggered entry into the native RF terminal, a new native HIA callback,
specific IRQ0 EOI with ISR readback, bounded rearm and native `IRETQ`.
Fifteen-register canaries and complete native frame logs agree with independent
QEMU CPU observations. The original profile control stops at its precise
saved-RF refusal. Wrong EOI, omitted rearm and zeroed frame-copy sources are
detected by distinct device, progress and CPU-frame observations.

## Retained files

| File | Contents |
| --- | --- |
| `checkpoint.json` | Exact delivery-source identities, final report digest, counts and archive digests |
| `report.json.gz` | Lossless final report with all 36 results and loaded-image identities |
| `originals.tar.gz` | All 295 original final-campaign files, including 26 frozen source inputs, native objects, all images, frame receipts, traces and process records |
| `original-file-manifest.json.gz` | File paths, byte sizes and SHA256 identities for every final-campaign original |
| `development-originals.tar.gz` | Earlier smoke, partial failed observer, focused controls, 34-case campaign and old-profile control runs |
| `environment.json` | Executed QEMU version, locked executable hash, local loader wrapper and package identities |

The first partial full run stopped because its observer applied asynchronous
IRQ saved-RIP semantics to the software `INT imm8` control. The corrected
observer requires the exact two-byte next-instruction RIP for that control.
The original failed report and raw observations remain in the development
archive. The earlier harness source bytes were not separately frozen, and
are not represented as final-campaign inputs. The final 36-run campaign freezes
all of its own inputs and rechecks those inputs and all native objects before
PASS.

The 56 logged records include six deliberately incorrect zero-copy control
records; they are not all reported as valid frames. Device delivery counts
also include admitted failure controls. A timeout or an unrelated CPU fault
never counts as a detected control.

The complete contract and reproduction command are in
`docs/native-kernel-rf-pit.md`. Initial capture-stack mapping/ownership,
general interrupt routing, SMP, CPL3 IRQ capture, DMA integration and complete
Linux process/platform behavior remain outside this bounded result.
