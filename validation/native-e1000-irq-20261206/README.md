# Qualified native e1000 INTx checkpoint

This is bounded real-device evidence, not full Linux acceptance. The final
campaign uses the exact endpoint/UDP6 runtime from main
`3247ff257cb585e85ccc15b17b7c0c0cb77e4059`, including the new UDP6 atomic-fragment
implementation. Bootstrap, explicit sleeping worker/ABI transport, and
independent diagnostics remain non-HIA.

## Final results

| Case | PC | Q35 | Meaning |
| --- | --- | --- | --- |
| 61 mixed frames | PASS, 92 IRQs | PASS, 92 IRQs | 61 RX, 31 exact replies per board |
| 241 mixed frames | PASS, 362 IRQs | PASS, 362 IRQs | 241 RX, 121 exact replies per board |
| Wrong master EOI | PASS, 1 refused IRQ | PASS, 1 refused IRQ | Slave clears, master IRQ2 stays in service, exact native guard refuses |
| Skipped ICR clear | PASS, 1 refused IRQ | PASS, 1 refused IRQ | PCI INTx and both PIC ISR bits remain, exact native guard refuses |
| Masked IMS | PASS, 0 device IRQs | PASS, 0 device IRQs | Actual RX DMA plus HLT/zero publication independently diagnosed; explicit NMI exits |

The final totals are **10 runs, 912 actual device IRQs, 908 successful native
IRQ publications/returns, 604 positive RX frames and 304 exact TX replies**.
There are 38 real UDP6 atomic replies, each paired with an invalid fragment
followed by valid atomic recovery, plus 12 ordinary UDP6 replies. All six
protocol families are exercised. The larger positive case wraps RX 15 times
and TX 7 times; RX and TX indices diverge after drops.

Every successful wake checks all 15 GPRs and RSP. Every IRQ record contains
actual ICR, phase, queue slots, PIC ISR before/after EOI, PCI command/status,
completion value, RDH/RDT/TDH/TDT, descriptor status/length words, and saved
RIP/RFLAGS. QEMU CPU traces independently observe vector 0x2b and saved CPU
state. The last IRQ's pre-release RDT and the final capture's post-release RDT
are checked separately. CF8 must retain the independent selector canary.

No runtime RX/TX completion polling fallback exists. Masking IMS leaves the
external packet in an RX descriptor with DD/EOP while the worker remains in
HLT and the IRQ phase/count stay zero. Only after read-only QMP diagnosis does
the host inject NMI. Neither a timeout nor an unrelated fault can pass a
control.

## Artifacts and identities

- `report.json.gz` is the full final report, including every packet, expected
  and actual wire bytes, CPU event, native log, process command and input hash.
- `originals.tar.xz` contains all **235 original final-campaign files**:
  56 frozen source inputs, native source/object/text, linked ELF/images,
  PCI/multicast/IRQ/DMA receipts, QEMU interrupt traces, peer/QMP records and
  the original uncompressed report.
- `original-file-manifest.json.gz` records every archived file's size and
  SHA-256. Archive members were reopened and checked against that manifest.
- `checkpoint.json` binds the final summary, all 56 direct/indirect project
  sources and artifact identities. Inputs, compilers, emulator/launcher and
  GNU/Python executables were reread unchanged after the campaign.
- `environment.json` records the runtime base and exact execution identities.
- `development-originals.tar.xz` and its manifest preserve **1,003 earlier
  files** separately. `development-stage.json` explains each earlier campaign.
  `pre-integration-report.json.gz` is the first complete baseline report.

The final uncompressed report SHA-256 is
`33b975a43be156680d4c4053aee43328e90622996a9ff9f2088f9f574230706c`.

The locked RF compiler is
`79002b59b2fc6ad16a2a3a450935f9b3e70c1648df6549a88c391bca3cbf50cd`;
the Core compiler is
`87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54`.
The actual QEMU 10.0.13 ELF is
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
The launcher supplies only its separately restored local libraries/firmware.

| Native subject | Raw object SHA-256 |
| --- | --- |
| IRQ callback/setup | `4d82ab06ab3d8b52226b08d73953d210ccae5dcbd4326af82d842788b86f61c5` |
| IRQ worker | `d576351cf8244e3a46c894f76599123d8fe5b28409e6db69c67efe5d3a879675` |
| RF raw entry | `ac48554ea22515ea9b1cfc0d2fe45df072a6e0af2a901d6fe46b6fe4c368fa90` |
| Integrated atomic-capable endpoint | `b5de8fbf79226bf32239e8b3a1f276bd69368707ba02b0e1b67e2ae651e27ac0` |

The report also binds the unchanged queue, PCI, multicast and IDT objects.
Each native module was independently compiled twice with an empty PATH and
the entire generated text was matched in the linked images.

## Development failures remain visible

The first monolithic source and a queue-plus-helper variant were rejected.
The initial explanation as a general 16-function compiler bound was wrong:
the same locked compiler accepts independent 17- and 32-function controls,
and its existing capacity qualification covers 192 functions. The original
source-shape refusal is not fully diagnosed. The chosen 16-/15-function
modules retain required queue functions byte for byte; the harness's local
16-function check is their conservative shape budget, not a compiler limit.
The observed admission counterexamples are described in
compiler-capacity-correction.json. Their object lengths were observed, but
raw object bytes were not retained before the executor disconnected. This
correction changes no frozen runtime source, harness, object, image or
final-campaign original.
An early observer incorrectly compared RDT before and after native release;
the failed report is preserved. A later named AF_UNIX QMP connection was
rejected by the executor; its failed case and original stderr remain visible.
Anonymous inherited socketpairs allowed the actual lost-IRQ control.

The earliest two-board smoke has its native sources, objects and images, but
its fixture source was not frozen as a campaign input. It is not used for
final source acceptance. The first complete campaign predates the atomic
integration. The second binds atomic-capable sources but still has zero
actual atomic inputs. Both are excluded from final totals. The final
`build/e1000-irq-qualified-03` campaign executes actual atomic traffic and
freezes all runtime dependencies.

## Reproduction and boundary

Use the command in [native-e1000-irq.md](../../docs/native-e1000-irq.md) with a
fresh output directory. The top-level Makefile must include
`tools/net_e1000_irq.mk`. A QEMU launcher requires `QEMU_BINARY` pointing to the
actual ELF. The final source baseline must match the hashes in the receipt.

The qualified contract is a single BSP, exclusive fixed e1000/PIC route,
owned mapped GS descriptor and stack, and one external frame in flight.
Physical hardware, arbitrary topology, shared IRQs, bursts, MSI/MSI-X, SMP,
user entry and general sockets remain unqualified. Full Linux acceptance is
**HOLD**.

