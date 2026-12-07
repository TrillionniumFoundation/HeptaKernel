# Native phase-masked INTx qualification, December 7, 2026

Two separate final campaigns qualify the same native HIA IRQ/worker sources.
All 69 Linux-campaign inputs and 63 burst-campaign inputs were reread unchanged
at integration. Both native objects are reproducible from the locked compiler
with an empty PATH and their complete text is bound to the executed ELF/image.

## Actual Linux TCP counterpart

`linux-report.json.gz`, `linux-summary.json` and `linux-manifest.json.gz` retain
the PC/Q35 paired-VM result. Each board exits Hepta33/Linux33 after five binary
echo rounds (1, 7, 64, 511, 512 bytes) and a positive-length EOF read. Each
Hepta run publishes 15 RX, 13 TX and 28 exact IRQ records. The host forwards
the original frames without packet synthesis or throttling.

`linux-originals.tar.xz` retains 93 campaign artifacts, the manifest and the
original Make log, including native objects/text, image, wire records, complete
owner/IRQ observations, CPU traces and both VM logs. This campaign reuses the
separately pinned Linux network image and configuration; it does not claim a
new Linux build. It does not observe a combined ICR cause by itself.

The two `irq-coalesced-linux-dev*-originals.tar.xz` archives preserve earlier
checker failures. Those pairs actually exited 33, but the independent checker
initially rejected the permitted descriptor IXSM bit and the already documented
pre-entry/delivered-frame RF difference. Only the final corrected observer
campaign receives PASS credit. The original unmodified driver's real combined
arrival failure remains in `validation/linux-tcp-peer-20261207/`.

## Real bursts and causal controls

`burst-report.json.gz`, `burst-summary.json` and `burst-manifest.json.gz` retain
all sixteen final PC/Q35 executions. The campaign observes 262 real hardware
IRQs and 256 published IRQ records. Reply-first and drop-first runs each
process 35 frames across the sixteen-slot ring. Both reply-first runs record
one actual TX IRQ with combined `ICR=0x81`; preceding independent device
observations establish phase2, IMS1 and completed subsequent RX descriptors.

Quiet-gap runs establish HLT and empty next DD before later packet recovery.
Five controls remove ICR acknowledgement, remove ICS rearm, use the wrong phase
mask, signal RX without DMA, or enter a worker with IMS enabled. Exact native
guards and unchanged descriptor/publication state are required. Missing ICS
requires two live completed-DD/HLT/no-cause observations before a diagnostic
NMI. Neither timeouts nor arbitrary faults receive detection credit.

The explicit NON-HIA UART fixture only controls test arrival windows. The host
sends real packets and observes the device; it does not write descriptors or
driver state. It is not part of the production HIA driver. The maximum queued
test burst is seven frames.

`burst-originals.tar.xz` retains 697 original final files and is verified
against the complete manifest. `burst-development-originals.tar.xz` retains
1,479 files from five earlier development campaigns, with a separate manifest.
Their observer failures and partial repeat results remain visible and receive
no additional PASS credit.

## Integration and scope

`integration-receipt.json` records the independent archive readback, unchanged
executed sources, workflow syntax validation, and the main Make target
expansions in `make-expansion.txt`. The final Linux campaign already used the
Make rule; the burst Make target invokes the qualified test entry with the
same compiler/emulator arguments and a new output directory. The subsequent
main include check does not claim additional guest executions.
Remote workflow status is separate from these local execution records.

This qualifies bounded combined-cause and burst recovery under the fixed
exclusive BSP/e1000 contract. Shared interrupts, arbitrary queue pressure,
SMP, physical hardware, general socket syscalls and unbounded liveness remain
open. All full Linux acceptance gates remain HOLD.
