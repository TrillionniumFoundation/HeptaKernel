# Off-stack retirement in the four-CPU guest

The [guest runner](../tests/test_x86_smp_reclaim.py) links the
[bounded HIA reclaimer](x86-task-reclaim-v1.md) with the existing
[paired migration](x86-smp-handoff.md) objects and four-CPU bootstrap.
Each CPU pair performs 16 round trips on one guarded 16 KiB stack.
The same task resumes on the sibling CPU 15 times. The task stacks
occupy different slots of one statically allocated 49,152-byte pool.

## When a stack can be cleared

The first controller binds the stack pool and four controller stacks
before the initial ready claim. The final owner yields onto its private
controller stack. On the normal path it retires the ready word, closes
the handoff and acknowledges generation 17. The receiving controller
checks terminal phase 132 and failed attempts to re-enter the task.
A four-way HIA rendezvous puts the final stack reads after the owners
have finished using their task stacks.

The [fixture](../tests/fixtures/x86_smp_reclaim/observe.c) copies the
old task bytes before the receiver acknowledges. The receiver passes
the address of a live controller-local word as its witness to the HIA
module. When both acknowledgements and all terminal invariants match,
the receiver clears the stack and the four words of its retired table
row. It verifies that a second release, recreation, claim, wake and turn
acquisition all fail. The freed range remains mapped so the observer
can verify the result. No subsequent task uses it.

| Image | Result |
| --- | --- |
| normal | Both receivers return their slots to the bounded pool. |
| missing-sender | The final owner's acknowledgement is absent. Both stacks stay intact. |
| missing-receiver | The receiving controller withholds its acknowledgement. Both stacks stay intact. |
| stale | A request names generation 15 with the same parity as the actual generation 17. |
| unsafe | The supplied witness is inside the retired task stack. Execution stays on the controller stack. |
| wrong-pool | The pool argument is displaced by one page. |
| active | The final owner has yielded but still holds its ready word and turn. Acknowledgement and release both fail. |
| split | Pair 0 returns its slot while pair 1 lacks one acknowledgement and retains its entire stack. |

## Capture and replay

Use GCC 13.3, GNU binutils 2.42, the locked kernel compiler `$K`,
QEMU wrapper `$QEMU` and [taskctx build](x86-task-switch-v1.md) in `$D`.

~~~sh
run_reclaim() {
    LC_ALL=C python3 -IB tests/test_x86_smp_reclaim.py \
        --compiler "$K" --switch-object "$D/switch-task.o" --qemu "$QEMU" "$@"
}
run_reclaim --output build/reclaim-raw
run_reclaim --output build/reclaim-raw --replay --pack build/reclaim-packed
run_reclaim --output build/reclaim-packed --replay
~~~

The runner checks the eight linked images and the native objects.
Replay rebuilds the images and verifies the exact capture inventory
without launching QEMU. Each 132,544-byte record includes the whole arena,
all controller results and turn observations, guard patterns, controller
witnesses, and both complete task stacks before and after the request.
The packed directory contains `summary.json` and `captures.bin.xz` in
summary order.

The model reconstructs the turn records, exact terminal state and stack
geometry. Since an inactive stack also holds compiler temporaries, the
runner checks its pre-clear bytes against a separate pinned SHA-256 for
each slot. It additionally checks the actual saved frame and low guard
against the independently reconstructed turn. A refused request must
leave the entire 16 KiB byte-identical. A successful one must leave
16 KiB of zeros. Both external guard ranges must remain intact.

Three normal boots and seven controls per board gave 20 PC and Q35
MTTCG captures. The six normal outputs shared SHA-256
`0ec125a7a9ff171155ad90db4d287f5e53352744a7c4d8171e566cc1e8cc4a17`.
There were 1,280 switches, 600 cross-CPU resumptions, 36 retirements
and 40 slot decisions. The 14 successful returns cleared 229,376 bytes.
The other 26 slots retained their full contents. Raw and packed replay
agreed. Each replay rejected 132,560 mutations covering every 64-bit
word of one capture per image, truncation and extension.

The two task stacks reached a measured 968 bytes of modified prefill.
The controller SP at each switch was 216 bytes below its top. These do
not bound deeper controller calls into HIA. The witness during cleanup
was 168 bytes below its controller top. The result assumes trusted
controllers, fixed mappings, no external pins and interrupts disabled.
General-purpose page reuse and full Linux acceptance remain open.
