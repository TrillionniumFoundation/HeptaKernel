# Re-dispatch on a reclaimed x86 task stack

The [guest test](../tests/test_x86_smp_reuse.py) starts with the original
[retirement workload](x86-smp-reclaim.md) on four CPUs. It snapshots the
inputs, checks the original observation fixture hash and compiles a
[new wrapper](../tests/fixtures/x86_smp_reuse/observe.c) around that
fixture. The bootstrap, HIA switch, admission, ready, handoff, selection,
update and reclamation objects keep their existing identities.

## A second lifetime

A second HIA rendezvous waits for all four controllers to finish the
retirement checks. On the normal path each pair's receiving controller
reserves its previously scrubbed slot with the
[HIA reuse module](x86-task-reuse-v1.md). The controller supplies the
new pristine frame only after reservation. The HIA publishes a fresh
ready word for task 2. Task 1's retired word at generation 17 and
closed phase 132 stay intact.

Task 2 enters on the same physical stack at generation 18. Its first
yield records the actual SP before ready release. The controller takes
a new ticket at generation 19 and resumes that exact suspended frame.
The task checks its local state and all six restored register values.
The second yield ends in retirement. The controller verifies that
neither ID can be reclaimed through the ready queue. The second task's
storage remains allocated.

The controller SP at each switch was 296 bytes below the top. The
first lifetime reached 968 bytes of changed stack prefill. The second
task's suspended SP was at depth 248. These measurements cover the
specific fixture and compiler.

## Images

| Image | Expected observation |
| --- | --- |
| normal | Both slots execute a fresh task, resume once and retire. |
| missing | Without the sender's acknowledgement, the old stack stays intact. |
| active | The original task still holds its ticket. Its stack stays intact. |
| split | Only pair 0 reuses storage. Pair 1's retained stack remains byte-identical. |
| stale-ticket | Task 2 is claimed, but selection with an older generation fails. Its complete pristine stack remains untouched. |
| exhausted | A separate terminal record at generation 2³⁹ minus 2 has room for only one claim. Reservation fails. |
| stale-generation | The receiver presents generation 15 for a slot released at 17. |
| wrong-cpu | The original sender tries to reserve the receiver's released slot. |

The exhausted image starts from a copy of the released pair page and
sets its phase, ready generation, acknowledgements and free generation
consistently near the limit. It uses the corresponding receiver parity.
It checks every word of that page after refusal. The original pair page
stays unchanged. The native host test also checks the adjacent successful
generation boundary.

## Reproduction

Use GCC 13.3, GNU binutils 2.42, the locked compiler `$K`, the pinned
QEMU wrapper `$QEMU` and the [taskctx build](x86-task-switch-v1.md) in `$D`.

~~~sh
run_reuse() {
    LC_ALL=C python3 -IB tests/test_x86_smp_reuse.py \
        --compiler "$K" --switch-object "$D/switch-task.o" --qemu "$QEMU" "$@"
}
run_reuse --output build/reuse-raw
run_reuse --output build/reuse-raw --replay --pack build/reuse-packed
run_reuse --output build/reuse-packed --replay
~~~

Each capture contains 165,312 bytes. The packed directory contains
`captures.bin.xz` and `summary.json`, with raw records in summary order.
Replay rebuilds the images without launching QEMU. It reconstructs
tickets, owner and generation fields, stack bounds, guards, suspended
frames, live register observations and the two fresh-task visits. It
uses separate pinned hashes for old and new inactive stacks containing
compiler temporaries. It also compares the final physical frame with
the linked register mapping and return PC. Every rejected reservation
must preserve the exact post-retirement bytes. The stale-ticket case
checks every word against the new entry symbol and pristine frame.

Three normal boots and seven controls per board gave 20 PC and Q35
MTTCG captures. The six normal outputs shared SHA-256
`f014341147bb167950366be312143ee2ce98b749632771508a0a7470d1eb4681`.
The full workload recorded 1,336 switches and 50 retirements. Task 1
accounted for 600 cross-CPU resumptions. Task 2 had 32 claims, 14 real
first entries and 14 resumptions. Four stale-ticket claims stopped
before entry. All ten nonreleased slots kept their original bytes.
Both replay modes agreed and rejected 165,328 observation mutations.

The guest assumes trusted controllers, two fixed CPU pairs, one address
space and interrupts disabled. The second task stays on its receiver
CPU. Unbounded reuse, preemption and full Linux acceptance remain open.
