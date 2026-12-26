# Paired cooperative task migration in the x86 guest

The [handoff test](../tests/test_x86_smp_handoff.py) moves one retained
task between CPUs 0 and 1, and a second task between CPUs 2 and 3.
Each CPU pair shares a single ready set, stack table and task stack.
Only a controller holding the [HIA turn](x86-task-handoff-v1.md) may
update the tables. All four controllers have disjoint 64 KiB stacks.

The test reuses the [four-CPU fixture](x86-smp-cooperative.md) bootstrap,
linker script and HIA CPU admission object unchanged. The existing
four-way rendezvous is unused. Each CPU pair advances independently.
The [C fixture](../tests/fixtures/x86_smp_handoff/observe.c) supplies
the workload and observations. The HIA objects provide the turn guard,
ready tickets, metadata operations and [cooperative switch](x86-task-switch-v1.md).

## Observed handoff

1. The owning controller acquires the matching turn. It takes a ready
   ticket, selects the recorded SP, then submits both to the HIA entry
   guard. Only the guard's nonzero return can reach the switch. A second
   entry request with the same arguments must fail.
2. The task checks its stack-local marker and visit count. From its
   own stack it reads the controller's suspended frame. The linked
   controller SP must belong to the CPU named by that turn.
3. After the task yields, its controller checks the inactive frame and
   guards. It records the actual outgoing SP and next generation,
   releases the ready ticket, then publishes the saved SP and next
   turn with the guard. The next controller waits for that publication.
4. On the sibling CPU, the task resumes inside its preceding yield.
   Its live callee-saved register values must match the other CPU's
   ticket. Its stack address stays fixed as the observed controller
   SP alternates between the two 64 KiB regions.
5. After 16 visits, the final controller retires the ticket and clears
   the published SP. The sibling must see terminal phase 132. A timeout
   alone fails this check. It tries another claim, wake, selection with
   the retired ticket, entry with the prior generation and entry with
   a hypothetical next generation. All five requests must fail.

The runner rebuilds all five images, checks direct call counts and
compares linked register loads, stores, switch bodies, return PCs and
GCC stack usage with the ABI. An independent model reconstructs the
complete 36,864-byte arena, CPU return values, all 48-word turn records,
terminal probes, task guards and controller guards. No observed SP or
register value is used to create the expected trace.

## Refusals

| Image | Attempt | Expected final phase per pair |
| --- | --- | --- |
| stale-sp | At turn 2 offer the aligned, in-bounds frame from turn 0 instead of the SP saved on turn 1. | 17, acquired |
| stale-ticket | Use the old ticket from the same CPU with the correct current SP. | 17, acquired |
| early | Publish after returning to the controller but before updating metadata or releasing the ticket. | 10, entered |
| stale-publish | Offer the previous selected SP after recording the new SP and releasing the ticket. | 18, entered |

The first two images record the failed attempt without switching to
that candidate. The last two retain the previous publication and block
the next turn. The fixture stops on refusal. It never frees the stacks.

## Reproduction and scope

Use the pinned kernel compiler `$K`, QEMU wrapper `$QEMU`, the
[rebuilt taskctx profile](x86-task-switch-v1.md) in `$D`, GCC 13.3
and GNU binutils 2.42.

~~~sh
run_handoff() {
    LC_ALL=C python3 -IB tests/test_x86_smp_handoff.py \
        --compiler "$K" --switch-object "$D/switch-task.o" --qemu "$QEMU" "$@"
}
run_handoff --output build/handoff-raw
run_handoff --output build/handoff-raw --replay --pack build/handoff-packed
run_handoff --output build/handoff-packed --replay
~~~

A packed directory contains `summary.json` and `captures.bin.xz`, with
66,624 uncompressed bytes per boot in summary order. Replay checks the
images, inventory, raw model and summary without booting another guest.
It rejects 41,650 mutations, covering one change per 64-bit word for
each image, truncation and extension.

Three normal runs and four control boots per board produced 14 PC and
Q35 MTTCG captures. There were 228 round trips, 456 switches, 200 actual
cross-CPU resumptions, 428 returned frames and 12 retirements. All six
normal runs shared SHA-256
`2bfd932ebbca596878acff9683127db9bc530ec0672559a1f49af81b86dc87ce`.
Controller suspension depth was 232 bytes. The four task suspension
depths were 392, 584, 776 and 968 bytes. The deepest changed prefill
was 968 bytes, leaving 15,416 bytes unchanged down to the stack base.

The two pairs are fixed and each task runs cooperatively with interrupts
disabled in one address space. The checks assume trusted controllers
and no unguarded stack or metadata writers. They do not establish
general CPU scheduling, preemption, address-space migration, stack
reclamation or full Linux acceptance.
