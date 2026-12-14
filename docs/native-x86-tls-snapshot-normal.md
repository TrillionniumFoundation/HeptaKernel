# Normal CPL0 TLS snapshot qualification

This fixture qualifies one bounded observation contract for
`native_x86_tls_snapshot(mutbuf32) -> u64`. It links the exact original
contract-7 object and runs it in an isolated, single-BSP QEMU PC or Q35 boot.
The subject is never loaded into the host process.

## Current evidence boundary

The exact 8a23 source has already been compiled twice with an empty PATH by
the qualified kernel-buffer compiler. The complete original object's SHA256 is
`5f64b0c3d229a35bcdf570f6c0234451af0b9ebea0cf318dea1819b35acb1eb1`.
The full 1,836-byte text has SHA256
`12cfab69f69bf21b21af4f664ddb21709af6cfb5933ca74a14de4cd928e5079a`.
Its export stack bound is 2,040 bytes; including a caller return, the unchanged
policy requires `3 * (2040 + 8) + 4096 = 10240` bytes within 65,536 bytes.
Those are compilation and static stack results, with zero subject calls.

Local execution of exact source `986e95470059db2b3d7881a102ca8a3645d69bc2`
passed both PC/Q35 boots and the complete driver reread: 128 entries, 32
successful snapshots, 96 shape refusals, 256 hardware before/after states,
16 repeated successes, 16,384 root bytes and 16,384 guard bytes compared.
The full synchronous stack requirement was 10,384 / 65,536 bytes, and both
loaded text observations matched the original subject. Host subject calls and
deliberate faults were zero; IF/DF refusal remained unexercised.

That local result is separate from the new independent CI, producer archive
preparation, and CI receipt programs, which have not yet executed. Default
syscall 158 and current HeptaKernel process integration remain outside scope.

## Original source and producer custody

The builder requires the exact source SHA256
`ddc13750cf337643baec9f07e05a1cd02df2124bf6c5e092ca43368ff86c4366`,
the unchanged ABI, and the 912,902-byte compiler SHA256
`b61044437f5c7f7f23c3d94e597f30ec4ad276e1ba0fe1e0d150de253184135a`.
That producer was qualified from source commit
`423908bbcdbf1c3eed1b7ebe2a53a19d571b9c65` in GitHub run 49340737632.
The component builder saves and rereads both native CLI inputs and outputs,
all explicitly named source inputs, tool identities, the full object, the
static-only shared library, and the complete output-file inventory.

The normal driver consumes that report through its verifier. It copies the
whole original object without symbol rewriting and links it with the normal
assembly transport. The contract observer binds the complete original text
and complete `.hia.kbuf` metadata in ELF64. The driver independently compares
all allocated sections, all PT_LOAD byte inventories, symbol values, complete
metadata, the original text, and the exact native CALL in the ELF32 boot image.
This is a contract-7 structural and text proof. It does not call the ordinary
24-object prelink gate or claim mixed-profile composition.

The guest also copies the entire loaded original HIA text before and after the
campaign. Both byte strings must equal the original object text. This observes
the start and end of the campaign, not every intermediate instruction fetch.

## Ordinary allocated-memory campaign

There are eight configurations. Nonzero bases point within three distinct,
allocated, identity-mapped 4,096-byte arenas. Zero is also used as an ordinary
legal base value. Visible FS and GS selectors are either zero or the fixture's
valid ring-zero data selector, 0x10. The fixture installs selectors first,
then FS_BASE, inactive-user GS base, and a distinct active-kernel GS base.

For each configuration, one allocation contains:

| Interval | Bytes | Role |
| --- | ---: | --- |
| 0..31 | 32 | Leading canary |
| 32..95 | 64 | Fully allocated root backing |
| 96..127 | 32 | Trailing canary |

The declaration sequence is `0, 32, 1, 32, 16, 31, 33, 64`. Every declared
extent is within the allocated 64-byte backing. Exact length 32 admits the
snapshot; all other declarations return full-width -22. No address is
unmapped, protected, out of its allocation, or deliberately faulting.
The second successful call uses the same allocation and tuple. Refusals
between successes also have their entire before and after state checked.

The independent Python oracle starts from a deterministic 128-byte pattern.
It predicts the complete next allocation using only the linked configuration
table and the public four-word contract. It never derives expected payload
bytes from the subject's output. Successful calls change exactly the first
32 bytes of root backing; the remaining 32 root bytes and both guards remain
identical. Refusals preserve the entire allocation.

Planned entries per machine are 64: 16 successful snapshots and 48 shape
refusals. Two machines therefore design 128 entries, 32 successes, 96
refusals, and 16 repeated successful calls on the same allocation. Final
reports calculate their counts from the decoded records and then reread the
complete streams. Replaying a saved report adds zero subject calls.

## Independent hardware observation

The assembly oracle separately reads FS_BASE (0xc0000100), inactive-user GS
(0xc0000102), active GS (0xc0000101), and the visible FS/GS selectors before and
after every subject entry. It also records RFLAGS, CS, RSP, and all six SysV
callee-saved registers. The driver compares each result against independently
constructed values from the exact linked arena symbols and configuration
table. Active and inactive GS are different in every row, so substituting
the active GS MSR cannot satisfy the tuple comparison.

Each accepted observation must have CS 0x18, IF=DF=0, the fixed expected stack
pointer, unchanged bases and selectors, and unchanged callee-saved registers.
The ordinary condition-code flags are allowed to change. No IF=1 or DF=1
experiment is part of this campaign; its refusal branch is not credited.

Every 560-byte record contains:

| Offset | Bytes | Contents |
| --- | ---: | --- |
| 0 | 32 | Ordinal, configuration, sequence, declared length |
| 32 | 40 | Requested FS base, inactive GS, active GS, FS selector, GS selector |
| 72 | 8 | Complete returned u64 |
| 80 | 64 | Hardware and RSP before |
| 144 | 64 | Hardware and RSP after |
| 208 | 48 | Callee-saved registers before |
| 256 | 48 | Callee-saved registers after |
| 304 | 128 | Complete allocation before |
| 432 | 128 | Complete allocation after |

The 80-byte stream header declares version and exact extents. The complete
record stream is followed by the two 1,836-byte loaded-text snapshots.
Truncated, trailing, reordered, inconsistent, or incomplete streams fail the
ordinary data comparison. No mutated object or image is executed.

## Fixed stack and ownership checks

The fixture reserves a separate, aligned 65,536-byte stack. Its stack, page
tables, three base arenas, root allocation, record array, and text-observation
arrays are pairwise disjoint and lie in the fixed writable load segment.
They are distinct from the executable subject text.

The driver binds the exact RSP-reset prefix and direct main CALL. It uses the
unchanged stack Analyzer over the complete reachable normal fixture functions
and the complete original HIA object. The fixture uses canonical frames.
At the subject call, the fixture owns 40 bytes of stack debt; the original
subject adds its return slot and measured 2,040-byte bound. The main return
adds eight more bytes:

`8 + 40 + 8 + 2040 = 2096`.

The unchanged capacity policy therefore predicts
`3 * 2096 + 4096 = 10384 <= 65536`. The actual decoder must establish that
bound, all call sites, balanced returns, and absence of unknown stack changes,
recursion, or indirect calls. This does not replace the component's independent
10,240-byte standalone receipt or prove interrupt/exception nesting.

## Run and retain

First create a fresh component output with the exact qualified producer:

```sh
python3 -I -S -B tests/x86_tls_snapshot_build_support.py \
  --compiler /path/to/qualified/compiler-3 --output /path/to/new/native
python3 -I -S -B tests/test_x86_tls_snapshot_normal.py \
  --native-report /path/to/new/native/report.json \
  --qemu /path/to/qemu-invoker --qemu-binary /path/to/qemu-system-x86_64 \
  --output /path/to/new/normal
```

The emulator ELF is pinned to the existing QEMU 10.0.13 identity
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
The driver retains all assembly/link/conversion and boot stdout/stderr, exact
tool identities, source copies, original object, both images, raw observation
streams, JSON comparisons, complete file inventory, and fixed-stack receipt.
Both the component and normal output directories are required for a complete
reread.

## Limits that remain explicit

The fixture establishes a known ring-zero, long-mode, single-BSP boot context
and directly configures GS as its kernel-active base. That is a fixture-local
precondition. The subject cannot infer current-task identity, epoch, ownership
of an inactive-GS value, or absence of asynchronous intervention from RFLAGS.
IF=0 does not exclude NMI, SMI, machine checks, migration by an external
supervisor, or a hostile hypervisor. The scoped run assumes those do not
interfere; it does not prove their absence.

The four source reads and byte stores are sequential, not an atomic hardware
snapshot or atomic publication. There is no intermediate validity flag,
rollback, exception recovery, live scheduler integration, or authoritative
20-word task state. The returned 32-byte tuple matches the existing planner's
snapshot data shape only. Any future default-158 integration must separately
bind task authority, exclusivity, FS/GS ownership, the complete call path, and
the eventual hardware/copyout commit. Production runtime and full Linux
acceptance remain HOLD.

## Independent CI

The dedicated workflow reads the committed producer archive at
`186f95939a37f129497d0369aee9e545f5a87870`, under
`validation/kernel-buffer-local-423908b`. The 441,520-byte archive has SHA256
`9d9b93507f88af0fd6845af14e2d219785570d3c471d5cf0224efdd42eac3eec`.
Its original local qualified-5 execution is distinct from the successful
producer CI at source 423908b. Preparation rereads all 665 members, 664
original files and 66 source bindings, and retains only the exact b610
compiler for execution. No archived subject is executed and no old RF or
fault qualification suite is invoked. The historical 745 producer calls
are not added to this new campaign.

The new receipt recomputes producer, component and normal-campaign readbacks,
binds exact reports and all current source Git blobs, requires empty Git
status, and retains complete source/tool/command/image/observation inventories.
It preserves the original capacity policy and all explicit scope exclusions.
The new CI remains pending its own execution; local PASS is not CI PASS.

## Explicit isolated-checker migration

The integration successor imports `tools/check_hia_kernel_buffer_stack.py`
for the typed component and fixture proof. This file is an unchanged copy of
the 32,792-byte observer used by the original 423 producer and 986 snapshot
qualification: SHA256
`9d81104685c9f4e2b95bd7b0274f88244bbae1f1aa91cb7add4101aed30bab49`.
The original canonical boot checker is restored to released SHA256
`bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37`.
No old checker module is patched or rebound, and no released lock is changed.

Archive preparation has one explicit source-role mapping: the current
`project/tools/check_hia_kernel_buffer_stack.py` must equal every byte of the
archived `project/tools/check_disk_init_boot_stack.py`. It records both names,
the current identity, and the separately restored legacy checker identity.
The normal builder additionally pins the independent module's path and hash.
The recorder includes both modules in its complete current Git source binding,
and the workflow watches every receipt dependency, including both checkers.
This preserves the original observer comparison instead of silently dropping
a source input after relocation.

The original 986 local 128-entry result and archive remain attributed to that
exact source. The isolated-import successor needs fresh native compilation,
normal PC/Q35 observations, stack proofs and complete readback before it earns
its own PASS. The hardware tuple, object hash, source HIA, 65,536-byte stack,
3-times-plus-4,096 policy, and all scope exclusions are unchanged.
