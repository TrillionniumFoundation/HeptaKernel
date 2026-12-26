# Cooperative x86-64 switching in a freestanding PC and Q35 guest

The [guest test](../tests/test_x86_cooperative_guest.py) exercises the
[taskctx primitive](x86-task-switch-v1.md) together with the existing
[ready set](../src/x86_ready_set_v1.hepta), [selector](x86-task-stack-selector-v1.md)
and [updater](x86-task-stack-update-v1.md). These four native HIA objects
own the ready words, stack metadata, ownership decisions and actual
switches. The [C observation fixture](../tests/fixtures/x86_cooperative_guest/observe.c)
supplies the initial frames, a bounded workload, scan cursors and checks.
It requests retirement after each task has run 16 times. There is no
libc or host scheduler in the image.

The [bootstrap](../tests/fixtures/x86_cooperative_guest/start.S) takes the
single-BSP subset of the [SMP fixture](../tests/fixtures/x86_smp_exchange/start.S)
and sends a fixed observation range to debugcon. There is one 64-bit
entry and no further CPU mode changes. Interrupts remain disabled.
The default kernel image and the original fixtures are unchanged.

## Reproduction

Use GCC 13.3, GNU binutils 2.42, the locked kernel compiler `$K`, the
pinned QEMU wrapper `$QEMU` and the
[rebuilt taskctx profile](x86-task-switch-v1.md) in `$D`. Run in a fresh
output directory from the kernel repository root.

~~~sh
run_guest() {
    LC_ALL=C python3 -IB tests/test_x86_cooperative_guest.py \
        --compiler "$K" --switch-object "$D/switch-task.o" --qemu "$QEMU" "$@"
}
run_guest --output build/cooperative-raw
run_guest --output build/cooperative-raw --replay --pack build/cooperative-pack
run_guest --output build/cooperative-pack --replay
~~~

The runner checks the raw switch object hash before aliasing `f0`, compiles
each companion source twice, and checks the object identities. It checks
the linked switch instruction sequence, the direct call, the GCC register
mapping, static frame sizes, text preservation through ELF conversion and
each boot image hash. It pins the wrapper bytes. Its runtime dependencies
remain external inputs.

Each boot writes 18,496 raw bytes. A packed directory contains
`summary.json` and `captures.bin.xz`. Decompression yields the captures
in summary order without separators. Replay rebuilds the executable and
independently predicts all words without starting QEMU. It checks the
exact summary and rejects missing or extra files. For each image the
runner also tests a one-bit change in each 64-bit word of one capture,
truncation and extension, totaling 13,884 refusals.

## Evidence

Tasks 1, 7 and 63 occupy disjoint 16 KiB stacks. The cursor starts at 1
and advances past the last claimed ID. The HIA ready set scans through
holes and wraps from 64. Each pristine frame begins at top minus 64.
The selector must return the exact saved SP associated with the ticket.
Before release the updater must accept the previous SP and the actual
suspended SP, then advance the metadata generation for the next claim.
Retirement skips the update and leaves the retained stack inaccessible
through that ticket.

Each 40-word record includes the ticket, selected and observed SPs,
stack-local address and evolving marker, visit count, update arguments
and results, action, release result, ready word, sampled peak and nesting
level. It includes both seven-word inactive frames and two sets of six
live register observations. A task's restored values belong to its
previous yield. Pristine entries have no previous values. The independent
model derives the return PC and register permutation from the linked
observer, and derives SPs from GCC frame sizes and the 56-byte switch
frame. The raw final state includes all 64 ready words and the complete
2,560-byte stack table. The fixture also checks the low 128 bytes and
both 4 KiB canary ranges of each task stack after every round trip.

| Image | Expected result per boot | Round trips |
| --- | --- | ---: |
| normal | All three tasks retire. A further claim and wakes fail. | 48 |
| overlap | Task 64 cannot claim a partially overlapping stack. | 0 |
| stale | An earlier ticket fails selection on a new claim. | 3 |
| foreign | CPU 1 cannot use CPU 0's ticket. | 3 |
| old-sp | An old SP displaced by 16 bytes fails after a real resumption. | 4 |
| alignment | A suspended SP displaced by 8 bytes fails after a real resumption. | 4 |

Both rejected updates leave the prior metadata and held ready word
intact. No malformed SP is passed to the primitive. Each normal boot
observed 96 switches, 45 task resumptions and 93 returning frames.
The three terminal yields remain suspended. Task suspension depths were
408, 600, 792 and 984 bytes. The deepest sample leaves 15,400 bytes to
the stack base. The controller suspension depth was 216 bytes. These are
samples at the switch boundary.

Three normal runs and five control boots on each board produced 16
captures, 316 round trips, 632 switches, 274 resumptions, 590 returned
frames and 18 retirements. The normal capture SHA-256 was
`73900d8fd370f8737f09fd4a74016a7e0194c877bdc1d8c1e8faaee9297a5909`.
Packed and unpacked replay agreed. This covers serial cooperative
switching with static mapped stacks. SMP, preemption, saving SIMD or TLS
state, changing address spaces and safe reclamation of stacks are outside
the fixture. Full Linux acceptance remains on hold.
