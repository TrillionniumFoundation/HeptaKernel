# Parallel cooperative switching on four fixed x86 CPUs

The [freestanding test](../tests/test_x86_smp_cooperative.py) runs the
[HIA switch](x86-task-switch-v1.md) under multithreaded QEMU TCG on PC
and Q35. It extends the [single-CPU test](x86-cooperative-switch-guest.md)
with a separate fixture. The original guest and hashes stay intact.

## Admission and task overlap

The runner reuses the four-CPU bootstrap from the SMP exchange fixture,
the unmodified HIA `f3` and `f4` admission and startup functions from
[the worker extension](../src/x86_smp_workers_v1.inc.hepta), and the
bounded wait from [the ready extension](../src/x86_smp_ready_v1.inc.hepta).
The latter changes its function ID to `f2` for composition. The startup
continuation returns the admitted CPU number plus one. The guest uses
the same ready, selector, updater and taskctx objects as the serial test.

Each controller takes ownership through its own ready set. Task IDs 1,
7 and 63 belong to that CPU's separate 64-slot namespace. The three
16 KiB stacks, 64 KiB controller stack, metadata table, raw observations
and register challenges have distinct storage on each CPU. The ready
ticket encodes the actual CPU. No two CPUs update the same stack table.

The [HIA rendezvous](../tests/fixtures/x86_smp_cooperative/rendezvous.inc.hepta)
uses four 64-byte-spaced progress counters in the admission arena.
Each CPU advances only its own counter with a checked compare and
exchange. Each publication must advance one phase and wait until all
four counters have reached that phase.

* On odd phases each task is running on its own stack. Before any of
  the four tasks yields, all four must have reached that rendezvous.
* On even phases the controllers have resumed. Before any controller
  can proceed, all four tasks have yielded for that dispatch.

A normal guest executes 48 such rounds and 96 phases. These checks
establish overlapping live tasks across four virtual CPUs. They do not
measure host instruction simultaneity. There are no interrupts, timers,
address-space changes or scheduling handoffs across CPUs.

## Observation checks

The runner compiles the [observer](../tests/fixtures/x86_smp_cooperative/observe.c)
four times with distinct CPU-local symbols. For each linked instance it
checks the direct call, return PC, actual register assignment and 31-byte
primitive. Temporary symbol aliases for inspection preserve the exact
loaded text. The model checks all 43 words of every row, including both
seven-word inactive frames, both sets of six restored register values,
the exact SP chosen on resumption, marker progression, ownership,
metadata generation, sampled stack peak and both rendezvous results.
First entries leave their restored-task observation zero. Final yields
remain suspended.

Every round trip checks all task guards and the controller's low 128
bytes. The final raw dump includes each task's two 4 KiB guard patterns
and low 128 bytes, every controller guard, all ready and metadata rows,
the entire startup arena and the four return codes. The model checks
every word including padding and unused records.

| Observation | Bytes |
| --- | ---: |
| Controller SP at suspension | 248 |
| Four task suspension depths | 440, 632, 824, 1,016 |
| Deepest changed stack prefill | 2,464 |
| Unchanged task prefill below that point, including the low guard | 13,920 |

The task's HIA rendezvous uses more stack than a switch sample. Its
wrapper, barrier and bounded wait allocate 112, 1,312 and 864 bytes.
Each also pushes two words, including the return PC. With the task's
128-byte C frame this gives the observed 2,464 bytes. Changed prefill
bounds the writes observed in this workload. It cannot prove the worst
possible stack usage.

## Refusal cases

| Image | State checked on every admitted CPU |
| --- | --- |
| foreign-select | A new claim remains held when its ticket is offered to the sibling CPU's selector argument. No second visit begins. |
| foreign-save | After the first real resumption and subsequent yield, the wrong CPU cannot update the saved SP or generation. The original owner remains held. |
| foreign-release | The right CPU records its new SP. A ticket naming the sibling cannot release the claim. The advanced metadata and actual held ticket both remain. |
| short | The BSP presents an arena one byte short. Admission returns minus 19 before the APs or tasks launch. All other observation words stay zero. |

Sibling IDs are paired by XOR with one. All refused operations take
place against the caller's private table. The fixture never switches
to an invalid SP.

## Reproduction

Use GCC 13.3, GNU binutils 2.42, the pinned kernel compiler `$K`,
the QEMU wrapper `$QEMU` and the
[rebuilt taskctx profile](x86-task-switch-v1.md) in `$D`.

~~~sh
run_smp_guest() {
    LC_ALL=C python3 -IB tests/test_x86_smp_cooperative.py \
        --compiler "$K" --switch-object "$D/switch-task.o" --qemu "$QEMU" "$@"
}
run_smp_guest --output build/smp-cooperative-raw
run_smp_guest --output build/smp-cooperative-raw --replay --pack build/smp-cooperative-pack
run_smp_guest --output build/smp-cooperative-pack --replay
~~~

The runner checks the QEMU wrapper identity. Installed runtime
dependencies remain external inputs. Replay rebuilds the five images
and checks the raw bytes and canonical summary without starting QEMU.
A packed directory contains `summary.json` and `captures.bin.xz`. Each
uncompressed record occupies 215,872 bytes in summary order.

Three normal boots and four controls per board produced 14 captures.
The six normal captures shared SHA-256
`64ca59cd224431277c1684a77747bfc377e0ad3c27633e636510133135a5597a`.
Across all images the fixture observed 1,240 round trips, 2,480 switches,
1,096 task resumptions, 2,336 returned frames and 72 retirements.
Unpacked and packed replays agreed. Each replay refused 134,930
mutations, covering each 64-bit observation word once for each image,
plus short and overlong inputs.

All storage remains allocated. This fixture establishes a fixed-CPU
cooperative path only. Shared-table updates, task migration, preemption
and safe reclamation remain open. Full Linux acceptance is on hold.
