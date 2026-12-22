# Ordinary wait4 mapped output

`native_task_wait4_mapped_copyout` adds status and resource-result output after
the existing ordinary-buffer wait4/rusage producer. The producer, raw planner,
terminal owner and resource-value sources remain byte identical. The new object
has no imports; callers explicitly serialize the successful producer and output
entries. A combined qualification links all five complete objects, including all
ten exports, fifteen ABI records and five original external relocations.

This is a bounded component contract, not a complete wait4 syscall or scheduler.
The implementation accepts one ordinary, externally bound 4 KiB page. It neither
walks page tables nor authenticates a current task, pins user memory, handles a
page fault, or proves physical ownership of a numeric user address. Full Linux
acceptance and default syscall integration remain **HOLD**. Source-only controls,
native compilation, host execution and saved readback are separate stages.

## Linux ordering and error priority

The reference is `gregkh/linux` commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, `kernel/exit.c` blob
`25a68e1a960529dbeb2dd3f966d81a21f8fe1399`.
`kernel_wait4` validates options and the INT_MIN selector, calls `do_wait`, and
only then stores the optional status for a positive child PID. Its syscall
wrapper copies optional rusage only while that return value is positive.

The original raw planner keeps Linux option/selector error precedence. The new
output stage consumes only a successful original public result. Status is written
first; a status range failure suppresses rusage. A later rusage range failure
keeps the completed status store. An event already consumed by the owner and the
parent's resource merge are not rolled back by either output failure.

Status and rusage destinations may be identical or overlap inside the page.
Rusage writes last and may overwrite some or all four status bytes. The two
written flags describe completed write stages, not the final visibility of each
byte. The three HIA roots themselves must be disjoint.

## Exact ordinary-buffer ABI

The machine entry takes three `(pointer, length)` pairs and returns a full u64.
Logical root lengths are exactly 32, 336 and 4096 bytes. A larger retained backing
allocation is allowed, but bytes outside each logical root remain untouched.

| Root | Range | Meaning |
| --- | --- | --- |
| Request, read-only | 0–31 | Four LE u64: version 1, optional status address, optional rusage address, bound page base |
| Work | 0–271 | Immutable complete original `HIAW4R01` public result |
| Work | 272–335 | New eight-word output reply |
| Page | 0–4095 | Ordinary writable page bound by the caller to the numeric page base |

The reply words are `HIAW4C01`, version 1, byte size 64, result-present, Linux
result bits, disposition, status-written and rusage-written. READY is cleared
before reply construction and written last. The caller must first check an
actual zero component return. A private error preserves the entire old work and
page, including a previously published READY value; stale bytes are not a new
successful result.

All public header fields are validated. A normal consumed event requires a
positive signed-32-bit PID, normal exit status bits only, matching result/PID,
the five exact boolean flags, nonzero child incarnation, and
`0 < event_epoch < registry_epoch_after`. The epochs need not be adjacent.
The original resource provider owns normalization of the 144-byte snapshot;
this stage copies its bytes opaquely. Nonchild dispositions require every absent
child field and every absent snapshot byte to be zero.

A zero component return publishes a reply. BLOCK_PENDING still has
result-present zero and does not complete a Linux return. WNOHANG publishes zero;
no eligible child publishes `-ECHILD`. These dispositions ignore all numeric
mapping fields and perform no page writes.

For a normal event, null outputs are skipped. If both are null, the page-base
value is ignored. Otherwise the base must be nonzero, 4096 aligned, and no larger
than `(1 << 47) - 4096`. A malformed descriptor is a private full-u64 `-EINVAL`
before any store. Destinations are checked by comparing the lower bound before
subtracting. The four-byte status needs offset at most 4092; the 144-byte rusage
needs offset at most 3952. Out-of-page destinations publish Linux `-EFAULT` in
this component's result.

The boundary refusal is an all-or-none check for that individual bounded store.
It is **not** a qualification of Linux cross-page copy, a partially faulting
`copy_to_user`, access to a protected page, or a page-fault recovery path. A
successful status followed by refused rusage is covered; partial bytes within a
faulting rusage transfer are outside this ABI.

Canonical public bytes alone do not authenticate a producer or freshness. The
integration owner must bind the prefix to the actual successful predecessor,
serialize shared state, retain allocations, and provide the page ownership and
numeric-base binding. Repeating this output entry does not itself consume an
event a second time.

## Qualification stages

Run explicit targets with `make -f tools/task_wait4_mapped_copyout.mk TARGET`.
No target implicitly changes the default kernel image or compiler locks.

1. `check-task-wait4-mapped-copyout-source` regenerates exact HIA bytes using the
   pinned author helpers. `test-task-wait4-mapped-copyout-oracle` runs thirteen
   independent source-only test methods with 570 byte-model calls.
2. `prepare-task-wait4-mapped-copyout` freezes the complete input closure and an
   exact host plan, without compiling, loading a native library, or entering a
   provider. Six enormous incorrect-length cases remain source-only because
   their advertised logical lengths exceed actual retained allocations.
3. `build-task-wait4-mapped-copyout-native` runs the unchanged original four-object
   producer build and verifier, preserves its full report, compiles the new
   object twice with empty PATH, and admits all five objects through the original
   prelink24 gate. The outer report binds the original report by exact fixed path,
   byte count and SHA256, then calls every original verification check.
4. `test-task-wait4-mapped-copyout` executes 590 new-copyout entries and 36 entries
   through the original producer: 626 total planned native entries. Fourteen
   histories use the producer's actual public prefix in the same retained work
   allocation, check output ordering, and exercise stale replay and fresh ECHILD
   after consumption. Original producer and copyout counts remain separate.
5. `verify-task-wait4-mapped-copyout-saved` replays original saved observations,
   full root bytes and four-phase journals using the independent models. It
   performs zero new subject entries and does not load the subject library.

The host retains all allocations, verifies disjoint complete ranges, checks
guards and full root bytes, checks current and saved sources before and after
every entry, and compares complete loaded `.text` before and after each call.
Raw observations are persisted before assertions. Attempt, return, raw and
verified counters are separate; an interrupted or failed run cannot be promoted
to a completed count. Failed directories are retained and new attempts use new
paths.

The complete five-object library must preserve every original text byte except
the five declared rel32 relocation slots, preserve all metadata without padding,
have no unresolved or dynamic relocations, and pass the original compiler locks.
All ten complete export graphs are analyzed against a fixed 65536-byte standalone
stack with `3 * (export_stack_bytes + 8) + 4096` required capacity. This is not a
proof of a real syscall's stack reservation or asynchronous interrupt behavior.

Build reports use `COMPILED`; host runtime qualification requires a separate
actual `PASS`. Prepared/source-only evidence must never be counted as native or
guest execution. The ABI file records the component contract; measured native
object identities, stack bounds and execution counts belong to each fresh report.
