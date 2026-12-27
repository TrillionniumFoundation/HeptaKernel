# Native task execution on reclaimed stack pages v8

V8 executes a second task lifetime on the eight physical stack pages reclaimed
by v7. The HIA initializer claims those pages at allocator generation 2,
constructs both complete interrupt-return frames, publishes a separate owner
registration and lease cell, and installs the new callback route. Two new task
entries then run through eight actual APIC timer interrupts and native IRET
handoffs. Native teardown retires that second owner and recycles the same eight
pages again, leaving them zero and free at allocator generation 3.

The original registration remains tombstoned. Its exhausted epoch is never
reset, borrowed, or reused by the new owner. The previous v7 source, caller,
linker and retained campaigns remain historical inputs.

## Two lifetimes and three independent counters

The allocator generation, each owner's lease epoch, and each owner's scheduler
generation have different meanings:

| State | Original owner | Fresh owner | Eight body pages |
| --- | --- | --- | --- |
| First lifetime ends | Tombstone; epoch `2^64-2`; scheduler generation 8 | Uninitialized reserved storage | Free at allocator generation 2 |
| Second lifetime is prepared | Unchanged | Registration; epoch 2; scheduler generation 0 | Owned at allocator generation 2 |
| Second lifetime runs | Unchanged | Held epoch 3; scheduler generation advances to 8 | Owned at allocator generation 2 |
| Second lifetime releases | Unchanged | Free epoch 4; scheduler generation 8 | Owned at allocator generation 2 |
| Second lifetime retires | Unchanged | Tombstone; epoch `2^64-2`; scheduler generation 8 | Zero and free at allocator generation 3 |

Fresh metadata is an explicit, distinct permanent reservation at CR3/PML4 plus
1,048,576. The initializer requires every word of that reservation to be zero
before claiming any page. Its ownership lease is initialized once through the
existing native registration operation. This is a bounded two-lifetime fixture;
it does not implement an unbounded allocator for registration objects.

| Fresh metadata | Offset from CR3/PML4 |
| --- | ---: |
| Registration, 80 bytes | 1,048,576 |
| Lease epoch | 1,048,656 |
| Saved frame 0 | 1,048,664 |
| Saved frame 1 | 1,048,672 |
| Scheduler generation | 1,048,680 |
| Terminal request | 1,048,688 |
| Callback descriptor | 1,048,704 |

Task bodies and permanent high guard pages retain the v7 layout. Body pages
0–3 and 5–8 are reused; guard pages 4 and 9 remain owned at allocator generation
1. All other ledger entries stay free at generation 1. The complete 64-word
ledger is checked at the stopped physical observation points.

## Native implementation

`src/x86_owner_task_generation_v8.hepta` preserves every original v7 private
function body and adds the second-lifetime operations. Repeated qualified
compilation yields the same native object for all three caller cases. The full
original v7 private machine-code prefix is compared byte for byte: 153,966 bytes,
SHA-256 `4dbd42ba5a8be712481bd3af4dc1dda620ea3bd7fd4437160088dd94d379d635`.

The new complete unrenamed object is 222,024 bytes, SHA-256
`9c8cf1a3a63760df6e89091995711cb857a75dff0b7c51d02793c31527fabf14`.

### Initializer: `hia_owner_next_initialize_v8`

The initializer takes the expected allocator generation and a pointer to a
48-byte configuration table. The table identifies the two new task entries,
the existing native IRQ entry, the new callback, the permanent failure sink,
and a distinct exception handler. It is aligned, bounded within the loaded
low image, and its six executable addresses are admitted before allocation.

Admission requires IF=0, the expected CR3-derived FS region, GS=FS, the old
tombstone and exhausted lease, cleared old frame roots, quiescent APIC state,
the complete generation-2 free-page ledger, and zero fresh metadata. Native
calls claim exactly the eight body pages. A private HIA operation constructs
each 160-byte frame using zero-to-value CAS writes: all 15 GPR canaries, new
RIP, CS=24, RFLAGS=514, stack top, and SS=16. Low guards are recreated inside the
claimed bodies; permanent high guards must retain their prior values.

The existing native registration operation creates the fresh owner with epoch
2 and a parked task-1 frame. Native route initialization replaces the retired
all-sink IDT with the timer IRQ and distinct exception gates, installs the
fresh callback descriptor, resets the APIC divider to the scheduler's admitted
pre-arm value, and transfers GS to the new descriptor. The unchanged native
timer provider arms the timer; the unchanged native restore provider enters
the newly constructed task-0 frame.

Result 0 means initialization completed. Result 1 means admission refused.
Result 2 means a failure occurred after a partial change; the caller halts and
does not roll ownership back or reuse partially initialized storage.

### IRQ operation: `hia_owner_next_irq_v8`

Each real hardware callback supplies the actual interrupt frame. The first
callback acquires fresh epoch 3 from epoch 2. Native frame admission checks
the expected stack, GPR canaries, and the new task's executable interval.
The existing native lease selection/mutation operation publishes the outgoing
frame and selects the other new task's saved frame. The existing IRQ provider
restores that selected frame and executes IRET.

Each new task checks its registers and stack, and increments a separate
progress counter. The eighth native callback quiesces the timer and publishes
the terminal request. The subsequent actual IRET enters task 0, which starts
terminal teardown. Hardware IRQ origins must alternate within the new task
intervals for the last eight deliveries; first-lifetime addresses cannot
substitute for those observations.

### Second detach, release and recycling

The fresh-owner detach and retirement operations specialize the existing
native contracts at the new metadata offsets. Detach uses native SIDT and
replaces every IDT gate and the fresh dispatch slot with the permanent failure
sink. The exception handler and sink are distinct addresses, as required by
the retained contract. The native terminal release advances held epoch 3 to
free epoch 4.

The native restore provider leaves the task stack for the permanent reclamation
control stack with RBP=0. A stopped physical observation records the actual
control-stack RSP, released epoch, final saved roots and both progress counters.
Only then does `hia_owner_next_reclaim_v8` retire the fresh registration,
exhaust its own lease, clear its saved frame roots, transfer GS back to FS, and
invoke the unchanged recycler on all eight body pages. The terminal observation
requires all 32,768 bytes to be zero and the ledger to report free generation 3.

The original retired owner's cooperative lease-acquire and saved-frame
mutation entries are actually called after the fresh registration is created.
Both refuse the old owner, even though its former physical stack addresses are
now used by new tasks. Their call and return sites are counted in the executed
trace; initial zero result storage is not used as a substitute for calls.

## Actual verification

The final campaign runs each case on both `pc` and `q35`, with one BSP under
QEMU TCG. Each caller case compiles the combined native owner twice. Existing
qualified scheduler, restore and RF IRQ objects are reused with their retained
identities; those historical provider compilations are not counted as new
compiler executions.

| Case, on both machines | Actual hardware IRQs per guest | New task lifetime | Final body-page state |
| --- | ---: | --- | --- |
| `native` | 16 | Eight IRQs; both tasks run; second owner retires | Zero, free generation 3 |
| `wrong-generation` | 8 | Initializer refuses expected generation 1 | Zero, free generation 2 |
| `nonzero-fresh-epoch` | 8 | Initializer refuses pre-existing fresh epoch 2 | Zero, free generation 2 |

The campaign therefore has six actual compiler processes and six actual
guests, with 64 hardware timer IRQs in total. Sixteen of those interrupts
belong to second task lifetimes. The positive debug stream is `TRHSILV`;
refusal guests finish with `TRHSN`.

The observer retains native inputs and outputs, assembly and link products,
hardware CPU/TB traces, QMP wire/journal logs, stopped CPU text and complete
physical dumps. It stops in genuine finite pause windows after the first
scrub, after fresh-frame construction, and after second-lifetime release,
then at the final halt. Loaded image bytes must match the linked ELF at every
stop. The exact original 32-byte GDT is admitted before accounting for the
single architecturally written data-descriptor accessed bit at GDT+21
(`0x92` to `0x93`); all other bytes retain exact comparison.

Saved replay validates retained artifact identities, compiler inputs and
repeated native output, original-private-prefix preservation, generated caller
sources, ELF-derived symbols/segments, physical CPU and memory observations,
actual IRQ origins, native call counts, and the computed summary. It starts
no new HIA compiler process or guest. The raw QMP journals are retained for
inspection; this focused reader does not claim the larger v7 reader's complete
wire-to-observation rebinding or independent reassembly/relink coverage.

Eight semantic reader controls per positive guest alter real retained evidence
and refresh the file identities before replay. They require rejection of old
epoch resurrection, ledger rollback, a surviving page word, a fresh owner
aliasing the old lease, a fresh frame entering an old task, an unowned fresh
page, an IRQ originating in the old lifetime, and a missing native handoff
call. These sixteen controls are reader tests, not additional guests.

## Reproduction and scope

Regenerate the checked-in native source and caller with:

```sh
python3 tools/x86_owner_task_generation_v8.py
```

Run against the retained qualified v7 campaign and its accessible tool/runtime
paths, then replay the resulting report:

```sh
python3 tests/test_x86_owner_task_generation_qemu_v8.py \
  --base-report /path/to/retained-v7/report.json --output /path/to/new-v8-run
python3 tests/test_x86_owner_task_generation_qemu_v8.py \
  --verify-report /path/to/new-v8-run/report.json
```

The accepted ai395 campaign is retained under
`/home/qq/hka51f-owner-v8-r1/campaign7`, with its exact source closure in
`/home/qq/hka51f-owner-v8-r1/final-repo`. Earlier probe directories remain
separate. Probe3 executed the second lifetime but failed its second detach
because handler and sink were aliased. Probe4 completed both lifetimes; its
first reader rejected the hardware GDT accessed bit. Campaign5 completed all
six guests; its initial saved replay exposed a reader field-name error.
Campaign6 completed its positive guest; its stricter reader incorrectly
expected detached callback slots to be zero instead of the required sink.
Those failures are retained as failures and are not included in the accepted
campaign's counts.

The retained `native-x86-owner-task-generation-v8-evidence.tar.xz` is 706,728
bytes with SHA-256
`7b49b46185e07b3d8911fe713e6f71bce32e8ddf96344e9faeba6da9c66559a3`.
It contains 611 files: the source closure, accepted campaign, compiler and
provider dependencies, and the earlier diagnostic attempts. After extraction
into an arbitrary directory, `python3 replay.py` validates the archive
manifest and replays the accepted report through archived path resolution.
That relocated replay also completed successfully. It needs Python and `nm`,
starts no compiler or guest, and does not require the original ai395 paths.

This closes the specific gap between v7's reclaimed-page data reuse and actual
fresh native task execution on those pages. It remains a fixed two-task,
two-lifetime BSP experiment. Dynamic metadata allocation, unbounded task
creation, SMP reclamation and TLB revocation, production boot integration,
userspace, broad drivers and complete Linux behavioral equivalence remain
outside this result.
