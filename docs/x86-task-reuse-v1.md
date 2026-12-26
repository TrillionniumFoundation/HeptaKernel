# One new task lifetime in a released stack slot

The [HIA extension](../src/x86_task_reuse_v1.inc.hepta) consumes a
[reclaimed slot](x86-task-reclaim-v1.md) once per CPU pair. Task 1 stays
retired. Task 2 uses the same 16 KiB of storage with a later generation.
The original ready word, closed phase, acknowledgements and cleared task
1 metadata are preserved.

The [native runner](../tests/test_x86_task_reuse.py) snapshots the
extension and reclaimer source, checks the reclaimer's SHA-256 and
composes the extension with its unchanged geometry, load and zero-range
helpers. It checks the object identity across two native compilations.
No existing kernel image or reclaimer object changes.

## Operations

Both exports take six unsigned 64-bit arguments in this order.

| Argument | Meaning |
| --- | --- |
| arena, length | The original aligned 36,864-byte arena |
| CPU | The receiving controller of the retired slot |
| generation | Task 1's exact terminal generation G |
| pool | The registered two-slot pool origin |
| witness | Address of a live local word on the receiver's controller stack |

Both calls validate the controller, retired word, phase, stack binding,
both acknowledgements and empty ready and metadata rows. There must
be room for two more claims. G may be at most 2³⁹ minus 3. The caller
must hold exclusive access on the receiver, with no external readers
or writers retaining the old stack.

1. Reserve with `f0`. The generation and free pointer must match the
   successful return to the pool. The HIA scans all 2,048 stack words
   and requires zeros. It replaces the free generation at page offset 48
   with G plus bit 63, detaches the free pointer, then returns the base.
   Only after success may the caller prepare a pristine inactive frame.
2. The trusted caller supplies the entry point at top minus 16 and
   leaves the six saved registers and final spare word zero. Publish
   with `f1`. The HIA checks that frame shape and requires a nonzero
   entry word. The caller remains responsible for a valid code address.
   The HIA consumes the reservation, marks G with bit 62, records task
   2's bounds, pristine SP and expected generation G + 1, then publishes
   task 2's idle ready word at G as the last write. Success returns G + 1.
3. Use the existing ready set, selector and updater on the receiving
   controller. The first claim yields generation G + 1. Record the
   first suspended SP before releasing that ticket. The next claim at
   G + 2 can resume the task. The tested profile retires task 2 there.

A zero result indicates a refusal without writes. On failed preparation
the reservation stays held. All-ones signals a conflicting write after
commit began. The caller must quarantine that slot. This bounded profile
does not return task 2's stack to a further lifetime.

## Host validation

~~~sh
python3 -IB tests/test_x86_task_reuse.py --compiler "$K"
~~~

The native suite tested both pairs at terminal generations 2, 3, 17 and
18. Two more cases per pair set up the penultimate ready word directly
near the generation limit, then exercised actual HIA claim, retirement,
acknowledgement, reclamation and reservation. G equal to 2³⁹ minus 3
allows two claims ending at the maximum generation. G equal to 2³⁹
minus 2 refuses reuse and preserves the released slot.

Ten reservations and 20 new claims passed, along with 676 refusals
checked against the complete allocation. These include missing release,
nonzero stack contents, old task tickets, a previous task 2 ticket,
malformed frames, wrong controllers and generation exhaustion. Host
checks use a nonzero metadata sentinel without executing the entry.
