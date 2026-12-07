# TCP6 plus legacy INTx checkpoint

This is an unqualified integration checkpoint before actual execution.
It preserves the test harness, workflow and Make fragment. Runtime sources
are unchanged from the qualified TCP6 endpoint `aa02de5` and the IRQ modules
on main `b7fcd52`; no new HIA semantics or successful device result is claimed.

The current independent peer constructs 249 inputs, 187 expected replies and
436 expected IRQs within unchanged target/log bounds. Those are expected
fixture sizes, not executed evidence. Actual PC/Q35 execution, exact causal
IRQ controls and full source/tool bindings still have to pass.

The workflow watches 78 paths, including all 74 currently bound local inputs.
The parent must include `tools/net_tcp6_irq.mk` when integrating the target.
No timer/retransmission, socket ABI, shared IRQ or full Linux claim is made.
