# Seven protocols through the native e1000 INTx worker

This integration is initially unqualified. Its first checkpoint preserves the
test and wiring before actual execution; no PASS result is claimed here.

The composition links the unchanged 60-function seven-protocol HIA endpoint,
640-byte TCP owner ABI/lifetime adapter, native RF-preserving interrupt entry,
e1000 INTx callback and native worker. The unchanged sleeping worker fixture
selects the owner adapter through its existing `NET_PROTOCOL_ENTRY` macro.
All protocol dispatch, TCP state transitions, packet construction, queue
publication, device completion, ICR clear and PIC EOI remain native HIA.
Bootstrap, the sleeping worker/ABI transport and byte observers remain non-HIA.

The old public six-protocol endpoint and its tests keep their original API.
The composed endpoint keeps its complete TCP record across IRQ returns and
stateless calls. Port E8 records the original u32 result and complete guarded
owner after each native call. The existing transport maps consumed-zero and
refused-UINT32_MAX to the same no-TX-descriptor path; the evidence distinguishes
both outcomes. A positive owner result reserves output. Native f8 publication,
hardware TXDW completion and native f9 RX release are separate observations.

The bounded interface is one BSP, one exclusive fixed e1000, one external frame
in flight and one passive TCP6 connection. The existing target<=255 and
512-record IRQ limits are preserved. A 249-packet stream retains every one of
the 179 TCP steps and adds seven positive and seven refused stateless inputs in
each of LISTEN, SYN_RCVD, queued ESTABLISHED, LAST_ACK and CLOSED. Expected
counts are 187 replies and 436 IRQ publications, within both bounds. The queued
ESTABLISHED insertion checks that other protocol replies cannot consume the
retained TCP data.

Qualification will require PC and Q35 positive executions, exact ICR-clear,
specific-EOI and IMS-mask controls, and completed semantic controls for TCP
misrouting and stateless owner clobbering. Each normal run must complete all
inputs with exit 33, and every owner status, owner byte, hardware event, native
log and wire response is compared with its independent expected value.
Semantic controls must complete normally and preserve valid IRQ transport;
timeout or a generic crash cannot count as detection. IRQ controls retain the
existing exact native refusal guard or independently diagnosed DMA/HLT/NMI
requirements. Fresh peer packets are generated only after guest readiness.

No automatic retransmission, elapsed-time source, congestion controller,
socket ABI, active open, multiple connections, arbitrary/shared INTx, concurrent
RX bursts, MSI, SMP or physical hardware is claimed. Full Linux acceptance
remains HOLD. The existing external Linux socket attempt remains BLOCKED by
the executor's AF_NETLINK permission; raw peer packets are not guest sockets.

After the parent Makefile includes `tools/net_tcp6_irq.mk`, use
`make test-net-tcp6-irq` with the locked Core and kernel/RF compilers, QEMU, and
a fresh `NET_TCP6_IRQ_OUTPUT`. A launcher requires its actual ELF path in
`QEMU_BINARY`. The test binds every imported local source, compiler and tool
identity before and after execution and preserves complete raw outputs.
