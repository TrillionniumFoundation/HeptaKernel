# Staged task-pair wait4 resource collection

This versioned ordinary HIA caller connects the existing task-pair authority
to the complete `native_task_wait4_rusage_step` object. The original authority,
raw wait planner, four-export terminal owner, resource value provider and
wait4 resource step remain unchanged and are all retained as complete objects.
The original task-pair caller remains in the six-object graph as well.

The three new exports are `native_task_pair_rusage_init`,
`native_task_pair_rusage_pit_capture` and `native_task_pair_rusage_syscall`.
Their shapes are respectively `(read304, read320, mut8632)`,
`(read160, mut8632)` and `(read160, mut8632, mut4096)`. Their full-width `u64`
results retain the original transport actions 0, 1 and 2. Every provider result
must be exactly zero before it is treated as success. Negative refusals retain
their bits; unexpected positive refusals become the original `-EIO` result.

## Protected state and publication

The first 1,280 bytes retain every original authority offset. The published
prefix is 1,488 bytes: parent cumulative child usage occupies `[1280,1368)`,
the retained child terminal value record `[1368,1456)`, and the four-word event
binding `[1456,1488)`. The binding is zero while the child is live. A successful
original normal exit publication binds version 1, the protected child PID and
incarnation, and that publication's actual ledger event epoch, which is 2 in
this no-reuse fixture. Subsequent entries check the complete binding.

The remaining bytes are private scratch: a 3,048-byte staged authority at
offset 1,488 and a complete 4,096-byte staged parent page at offset 4,536.
Within the staged authority, the first 1,488 bytes mirror the live prefix;
the resource step's separate 336-byte live view starts at 1,488 and its
1,224-byte workspace starts at 1,824. These views never alias the original
raw request, each other, or the independently owned external parent page.
All scratch bytes are retained for observation; a nonzero component refusal
preserves the entire published prefix and external page.

The 304-byte boot input contains the original 128-byte configuration followed
by two original 88-byte resource records, parent cumulative children first
and child terminal total second. Both records must have the same valid page
shift. They are explicit protected fixture inputs. This caller does not
obtain scheduler timestamps or claim to measure running-task CPU time.

## Waiting and collection

The actual 160-byte PIT/SYSCALL frame is never rewritten. Its existing
register order, selectors, task selection, PID/incarnation, CR3 and entry
checks remain those of the original task-pair authority. This frame layout
is different from the separate default-task authority's layout.

The original raw planner runs before bounded output-pointer checks. Status
remains NULL or exactly `0x600100`; resource output is NULL or exactly
`0x600200`. The corresponding ranges of the already mapped parent page are
four bytes at offset 256 and 144 bytes at offset 512. Arbitrary user-pointer
mapping and copyout fault recovery are outside this component.

For a nonpending original plan, the deep wait path writes a private four-word
record, `TPRWAIT1`, disposition, waking flag and status pointer, then returns
internal value 3. The outer caller clears this record before dispatch and
resumes collection only when the marker, original READY plan, exact pointer,
saved parent `wait4` number, current task, waiting state and normal child exit
state all match. Value 3 is never a transport action. Nonzero provider status
alone cannot authorize resumption.

After the deep call unwinds, the complete resource step replans the unchanged
request against a disjoint staged ledger and collects the terminal child's
resource record. Its entire 352-byte planner workspace must equal the first
original plan. Only then are the resulting ledger and parent cumulative usage
copied back into the staged authority. The original finish order marks the
child reaped, copies status, copies the child snapshot when requested, writes
the parent's saved result, clears the pending wait and selects the parent.
Finally the wrapper publishes the complete live prefix and complete parent
page. NULL resource output still performs exactly one parent accumulation.
The original resource provider supplies all wrapping, maximum and timeval
conversion semantics.

## Qualification boundary

Initial native qualification compiled every complete object twice with an
empty PATH. The unchanged native gate admitted six objects, 28 ABI records
and 13 relocations at its original capacity of 24. Linked metadata occupies
9,152 bytes and contains all 15 exports. The original caller remains present
with its original 58,480-byte required stack.

The direct nested attempt required 76,192 bytes and failed the unchanged
65,536-byte limit. The staged continuation requires 63,184 bytes under the
original rule `3 * (measured_bound + 8) + 4096`; init requires 31,984 and PIT
capture 42,112. These are standalone complete-export graph measurements.
They do not prove guest bootstrap, fault, IRQ or syscall stack bindings.

This source batch is a compiled candidate. Host and normal CPL3 guest
campaign results must be supplied by their separate, exact-source-bound
reports. It does not qualify the default runtime route, dynamic fork, task
reuse, resource reclamation, real scheduler samples or full Linux acceptance.
The main Makefile and previously qualified providers remain byte-for-byte
unchanged. All new build entry points use an independent make fragment.
