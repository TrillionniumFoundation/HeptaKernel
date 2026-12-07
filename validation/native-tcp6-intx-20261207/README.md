# Native seven-protocol TCP6 through real legacy INTx

The complete campaign at source parent `518538abf013991b2acbfe07d323add771af6dac`
passes **12 actual QEMU executions**. All **74** bound project inputs and all
tool/compiler identities were reread unchanged. This closes the bounded
integration from actual e1000 INTx through the HIA worker and retained TCP
owner to real packet transmission. Full Linux acceptance remains **HOLD**.

## Observed results

| Runs | Required and observed result |
| --- | --- |
| Native PC and Q35 | Each completes 249 RX inputs, 187 exact wire replies, 436 hardware IRQs/native publications, and 250 exact original-status/guarded-owner records |
| Wrong master EOI on both machines | One real RX IRQ, pending master cascade, zero publication, exact native `post-frame-null` refusal guard |
| Skipped ICR clear on both machines | One real RX IRQ, asserted PCI INTx/PIC state, zero publication, exact native refusal guard |
| Masked IMS on both machines | RX DMA and external bytes present, CPU in HLT, zero IRQ/worker publication; only then an explicit QMP NMI produces the diagnostic exit |
| TCP misrouting on both machines | All 249 inputs complete normally, 284 IRQs and 35 TX completions; the independent wire/owner oracle detects the semantic error |
| Stateless owner clobbering on both machines | All 249 inputs complete normally, 249 IRQs and zero TX completions; the independent owner/wire oracle detects the semantic error |

All six normal executions, including semantic controls, exit 33 and satisfy
the same complete IRQ/queue checks. All six IRQ controls exit 35 through the
specified guard or diagnosed NMI. No timeout, failed compilation or generic
CPU crash counts as control detection. Every actual PCI observer checks ten
calls and every multicast observer checks six calls.

Each positive carries 179 original TCP steps and 70 stateless inputs. The
stateless batches visit LISTEN, SYN_RCVD, queued ESTABLISHED, LAST_ACK and
CLOSED; 28 calls occur while the TCP echo queue is retained. All 640 owner
bytes and both 16-byte guards are checked after every call. The 16 consumed-zero
and 46 refused-UINT32_MAX input statuses remain distinguishable in the original
u32 records, although both use the existing transport's no-TX path. RX and TX
rings wrap 15 and 11 times respectively.

The original IRQ limits remain unchanged: at most 255 input frames and 512
interrupt log records. The 249-input/436-IRQ positive run fits both bounds.
These finite counts are not production coverage percentages.

## Source and publication boundaries

No existing runtime source was changed. The complete 60-function endpoint,
standalone TCP body, stateless protocol bodies, IRQ callback, RF-preserving
entry, native worker, sleeping fixture and state-lifetime adapter are retained.
The module and linked-image checks bind their entire native text sections.
The IRQ callback still owns ICR clear, specific PIC EOI, device completion and
state publication. The worker still owns TX descriptor publication and RX
release. Assembly supplies boot, sleeping transport, the owner ABI and byte
observations; it does not parse protocols or select TCP transitions.

The owner record is separately reserved below DMA and outside the raw stack,
with its exact linked extent checked before execution. Actual log and CPU
trace entries bind each RX/TX completion to the correct sleeping worker,
descriptor index, packet length, queue pointers, ISR/ICR/PCI state and saved
RFLAGS. Positive protocol status reserves output; it is not itself proof of
hardware transmission. Submission, TXDW completion and later RX release are
separately observed.

## Preserved original archive

`native-original.tar.xz` contains the complete original
`build/tcp6-intx-518538a-r1/` directory: 74 frozen source copies, native and
observer objects, entire linked images, external packets, owner/IRQ/PCI/MTA
binary observations, full QEMU interrupt traces, QMP receipts, logs and final
report/environment. The execution process itself compressed and persisted the
archive before returning. It was then uploaded and matched to its Git blob.

- Bytes: **390,852**.
- SHA-256: `3fd5c241f1791ab6b1c6fcbac6759ce118cc6eac525ecd6d9ced634191eacd81`.
- Git blob: `7f6dc31ba638c4824a72f2b6b2b8a780941d6dc0`.

`summary.json` gives separate positive/control counts. `environment.json`
records the actual command, host kernel, locked compilers and execution tools.
Reproduce with `make test-net-tcp6-irq` after the parent Makefile includes
`tools/net_tcp6_irq.mk`, supplying the Core and kernel/RF compilers, QEMU and
a fresh `NET_TCP6_IRQ_OUTPUT`. A QEMU launcher also needs `QEMU_BINARY`.
The workflow watches all 74 bound inputs and four Make/bootstrap entry points.

## Remaining scope

This is one BSP, one exclusive fixed controller, one external frame in flight
and one passive bounded TCP6 connection. It has no elapsed-time source,
automatic retransmission, congestion control, active open, connection table,
guest socket ABI, shared IRQ, burst RX, MSI, SMP or physical-hardware evidence.
Publication failure and packet-loss recovery remain explicit future work.
The separate Linux socket route through passt remains BLOCKED by the
executor's AF_NETLINK permission; no guest socket connection is credited.

## Main integration

The fresh top-level Make campaign repeats all 12 cases. `main-integration.json`
binds every fresh original, report, manifest and root observer review. All 74
project inputs exactly match the checkpoint and were reread. Runtime objects
and the one-frame-at-a-time contract are preserved. Concurrent RX/TX cause
coalescing remains outside this qualification.
