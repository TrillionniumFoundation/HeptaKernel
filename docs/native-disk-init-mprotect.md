# Bounded non-executable mprotect in the default runtime

**The bounded default-runtime mprotect campaign passes.** Four normal PC/Q35
boots execute 140 syscalls and complete all 140 user returns on one frozen
64-object image. These include 84 `mprotect` requests, interleaved with
anonymous mapping, release, normal memory access, `getpid` and VFS calls.
The programs retain page contents through RW, RO and NONE transitions,
restore RW access, and finish with every anonymous owner released and the
six initial user frames retained. Whole-Linux acceptance remains **HOLD**.

The [integration receipt](../validation/native-disk-init-mprotect-20261212.json)
records the exact image, reports, review evidence and archive identities.
This document describes the new permission semantics and their measured
scope. The [anonymous-runtime document](native-disk-init-anon-runtime.md)
provides the original ownership, resident-context and publication design.

## Interface and source changes

The same HIA frame/coordinator object now routes normalized syscall numbers
9, 10 and 11. It retains the original frame admission and VFS fallback. No
assembly mprotect implementation or additional privileged import was added.

| Responsibility | Source or contract |
| --- | --- |
| Permission transaction and ownership checks | [disk_init_anon_coordinator.hepta](../src/disk_init_anon_coordinator.hepta), [coordinator ABI v2](../compatibility/disk-init-anon-coordinator-abi.json) |
| Same-object syscall route | [disk_init_vm_frame.hepta](../src/disk_init_vm_frame.hepta), [frame ABI v2](../compatibility/disk-init-vm-frame-abi.json) |
| Reproducible frame composition | [author_disk_init_vm_frame.py](../tools/author_disk_init_vm_frame.py), [frame binding](../tests/disk_init_vm_frame_build_support.py) |
| Retained map and shadow providers | [disk_init_anon_map.hepta](../src/disk_init_anon_map.hepta), [disk_init_anon_shadow.hepta](../src/disk_init_anon_shadow.hepta) |
| Exact final-state observation | [disk_init_anon_observer.py](../tests/disk_init_anon_observer.py) |
| Independent ordinary native host campaign | [test_disk_init_anon_coordinator.py](../tests/test_disk_init_anon_coordinator.py) |
| Normal guest programs and independent permission model | [test_disk_init_mprotect_runtime.py](../tests/test_disk_init_mprotect_runtime.py) |

The frame entry still receives `raw[160]`, `user_copy[4096]` and
`system[81920]` mutable views. Within the system context, the coordinator
receives the immutable original pool and original six-frame claim, each
12,288 bytes, plus its 40,960-byte mutable context. Official metadata remains
a complete 4,096-byte capacity, adjacent to the 544-byte ownership book.
Logical metadata length remains a separate value; it is never substituted
for the capacity of a borrowed metadata view.

The saved x86-64 argument fields remain explicit:

| Linux argument | Register | Offset in the saved 160-byte frame |
| --- | --- | ---: |
| 1 | RDI | 24 |
| 2 | RSI | 32 |
| 3 | RDX | 40 |
| 4 | R10 | 64 |
| 5 | R8 | 48 |
| 6 | R9 | 56 |

The route normalizes the syscall number to its low 32 bits. It preserves
the complete saved frame except the full-width Linux result in RAX. The
guest campaign includes 18 requests with deliberately nonzero high number
bits and compares all 160 returned register bytes for every call.

Object count remains 64, with separate ordinary graph sizes `[32,8,4,2,1]`.
The [VM-view profile](native-hia-vm-views.md) still permits exactly the
declared publish and zero privileged imports. Generic ordinary admission,
borrowed-view checks and other compiler profiles retain their prior scope.
The composed source preserves the coordinator bodies and original frame
adapter under its explicit source binding.

## Bounded protection policy

`mprotect(address, length, protection)` operates only on owned pages in
`[0x40200000, 0x40240000)`, the existing 64-page anonymous window. It does
not change the six initial code, data and stack mappings. All supported
anonymous permissions remain non-executable.

| Protection value | Meaning in this runtime | Present | Writable | NX |
| ---: | --- | ---: | ---: | ---: |
| 0 | Retained owner with no user access | 0 | 0 | 1 |
| 1 | Read-only | 1 | 0 | 1 |
| 2 | Write request normalized to read/write | 1 | 1 | 1 |
| 3 | Read/write | 1 | 1 | 1 |

Protection values outside 0 through 3 return `-EOPNOTSUPP` (`-95`) before
the map planner runs, including requests whose length is zero. For supported
protections, the planner checks page alignment before handling zero length.
An aligned supported zero-length request succeeds without publication,
including an address outside the anonymous window. Unsupported protection
and misalignment are therefore not hidden by an empty length.

Nonzero lengths round upward to 4,096 bytes. Both rounding overflow and
overflow in `address + rounded_length` are rejected without publication.
The qualification includes separate normal syscall cases for these two
arithmetic boundaries. Unsupported execute permissions, an out-of-window
start, a hole at the first page and requests extending beyond available
ownership also have independently derived results.

### An ENOMEM result can commit a positive prefix

The retained map provider has explicit prefix semantics. If it finds one
or more owned pages before reaching a hole or the end of the window, it
can return `-ENOMEM` (`-12`) together with a nonzero protected prefix. The
coordinator validates and publishes that exact prefix, advances generation,
toggles the active table and returns the original negative Linux result.
Pages after the prefix retain their previous permissions.

For example, if slots 0 and 7 are owned but slots 1 through 6 are empty,
protecting eight pages from slot 0 changes only slot 0 and returns
`-ENOMEM`. If the first slot is empty, the same error has no published
prefix and official state remains unchanged. A negative result alone is
therefore insufficient to infer that no permission change occurred.

A supported nonempty request that already has the requested permissions
still publishes a transaction and advances generation. A supported empty
request does neither. The public state records the committed operation,
first slot, count and original Linux result, including a committed `-12`.

## Ownership and publication order

Protection keeps every physical page, its arena, the free count and its
contents. The coordinator performs two PMM count queries; the protect path
does not allocate, release or zero a page. Its new preservation check compares
all 4,640 official metadata/book bytes with the staged owner view, except
the separately checked eight-byte book generation field at relative offset
4,112. The complete metadata capacity, unused metadata tail and every owner
slot must agree.

The transaction first authenticates live ownership against the original
pool and six-frame claim, then checks the publication state and current
owned table. It stages the complete metadata and book, obtains the exact
protect prefix, checks unchanged owners and counts, and builds the inactive
shadow table. The shadow result must cover exactly the admitted prefix.

Only then does the existing privileged publisher change the fixed parent
entry and reload the same CR3. Bounded copies publish official metadata,
book and state afterward; there is no fallible provider call after a
successful hardware publication. This ordering is qualified under the
declared exclusive BSP scope, with kernel IF clear and no NMI or other
writer to these owned roots. It is not an SMP transaction protocol.

An early refusal preserves official ownership, the active table and the
public state. Private scratch and an inactive candidate table can change
before refusal. A publisher refusal returns `-EIO` and does not receive
prefix-commit credit. A successfully published protect prefix with a
negative Linux result is a committed transaction, not an early refusal.

### Accessed and dirty history

The shadow provider retains existing accessed/dirty bits when changing
permissions. A previously accessed page can therefore retain A/D history
after it becomes owned but nonpresent under protection 0. Those bits do not
represent a new successful access to a nonpresent mapping.

The guest model derives A/D history from its own normal read/write actions.
The observer narrowly masks hardware A/D variation for an independently
expected present leaf. For an independently owned nonpresent leaf it
compares every bit, including the predicted retained A/D history. Empty
and out-of-window slots must be exactly zero; they receive no A/D allowance.

## Qualification evidence

### Ordinary native component campaign

The coordinator host campaign passes 532 actual native entries: 42 init
entries and 490 syscall-shaped entries. It compares 34,603,014 complete-root
bytes and 102,144 canary bytes. There are 273 committed transactions,
including eight committed partial-protect `-ENOMEM` results, and 50 explicit
checks that protection preserves ownership and free counts.

These calls execute the actual ordinary PMM, map, shadow and ownership
providers. The two privileged terminals are arithmetic-only test doubles
that check transported lengths and return chosen statuses. Thus this
campaign has zero actual privileged terminal executions, guest syscalls,
CR3/TLB operations or physical-page writes. It establishes native component
behavior and refusal preservation; it does not alone qualify hardware
permission enforcement or preservation of actual physical contents.

### Four normal PC/Q35 boots

The runtime campaign runs two authored `/bin/init` programs on each of PC
and Q35, with normal ext2 disk input and the same kernel image. Programs
exercise RW to RO to NONE to RW transitions, normal read-only access,
write-only normalization, repeated protection, an interior hole,
window-end prefixes, zero length, both arithmetic-overflow cases and
unsupported protections. VFS and `getpid` calls are interleaved.

The programs read every qword of a newly mapped page to check zero contents,
write and reread full-page patterns, and verify retained contents after
restoring access. Full-page comparisons OR all mismatches, so differences
cannot cancel. Each 160-byte returned register record is saved before
flag-changing verification instructions. QMP only stops, reads and quits
the VM; it never writes guest memory or registers.

| Measure | Four-boot result | Evidence scope |
| --- | ---: | --- |
| Syscall captures / completed returns | 140 / 140 | Actual saved call and return records |
| mprotect / mmap / munmap | 84 / 16 / 16 | Actual program requests and results |
| getpid / VFS calls | 12 / 12 | Actual interleaved requests and results |
| Committed protection transactions | 56 | Independent request history, checked returns and final roots |
| Protected page instances | 316 | Model count; repeated protection counts a page again |
| Committed prefix ENOMEM results | 14 | Negative returns with independently expected prefix publication |
| Early protect errors / empty protect successes | 24 / 4 | Expected no-publication results |
| All publication transitions | 86 | Independent history reconciled with final generation and active index |
| Anonymous allocations / releases | 426 / 426 | Model-derived transitions, checked against results and final metadata |
| Full pages checked zero | 426 | Actual user reads of all 512 qwords per page |
| Full-page pattern writes / comparisons | 494 / 680 | Actual user actions and complete saved check records |
| Zero qwords / pattern qwords compared | 218,112 / 348,160 | Actual full-page user verification |
| Predicted dirty physical reuses checked zero | 170 | Independent allocator prediction plus actual user zero checks |
| Returned register bytes compared | 22,400 | Complete 160-byte return records |
| Final VM publication bytes compared | 51,840 | State, book, metadata and both tables across all boots |
| Initial user-frame bytes compared | 98,304 | All six initial frames in every boot |

The 40 errno returns comprise 24 `-ENOMEM`, four `-EINVAL` and 12
`-EOPNOTSUPP`. Fourteen of the `-ENOMEM` returns publish a positive protect
prefix. Provider call counts and allocation/reuse counts are not individually
instrumented native events; they are explicitly model-derived.

Both programs finish with an empty active anonymous table and book. The
final inactive table retains the previous protected mappings, allowing
independent comparison of a mixture of permissions:

| Program | NONE leaves | RO leaves | RW leaves | Empty leaves |
| --- | ---: | ---: | ---: | ---: |
| A | 16 | 16 | 32 | 0 |
| B | 8 | 4 | 48 | 4 |

Final official PMM metadata equals the independently derived original
six-frame claim. The six initial physical pages, loader reservations,
unchanged disk, retained VFS state and both page tables are checked from
saved observations. Intermediate official roots and private scratch are
not sampled during these boots. The expected permission history does not
come from observed native book, PTE or reply values.

The additional 56 existing-regression boots also pass on the same image.
Together with this four-boot campaign, the consolidated qualification has
60 boots, 1,654 syscall captures and 1,648 completed returns. Deliberate
terminal cases account for the different totals; the integration receipt
retains the individual campaign counts and scope.

### Exact identities

The qualified ELF32 image is 1,902,480 bytes and has resident kernel end
`0x3a6000`.

| Artifact | SHA-256 |
| --- | --- |
| Runtime ELF32 | `7b4e68daa40e211c6c485810123499ffbff305a5824ff4d00bcb4c7f52c1d7a5` |
| Runtime build report | `fbb527caf366bd3acdf2a6332bf370ff1b69c075cd3e3721848035b3cbc67336` |
| Four-boot mprotect report | `c153d8d39ce8f546241db593d77970945289f0fa8fe4619812a7871b3d4d0da9` |
| 532-entry host report | `856ce586505106abc9f6239c39b21d5ca3071d830046bc5b8f1e06ab444a0cfe` |
| Coordinator HIA source | `08acd1e2d07f82b5c0512dee834b3d6fa1fee5bdd45f427a6d739de8d14419b2` |
| Composed frame HIA source | `0fb2e3b3cd6befffd6d04eaef5da8c88ccc56b339ac6d616e2e44848a8330c3a` |
| New guest test | `cdb26e13085d4e012550d94e8906cda9760370fd0fb5eac1aa0579a73faece82` |

The runtime build report is still marked `BUILT` with
`runtime_qualified: false`: a successful build is not a guest result. The
separate four-boot report is marked `PASS` with
`bounded_nx_mprotect_lifecycle_qualified: true`. Input sources, tools,
runtime objects and disks are reread and their identities checked by the
campaign. The consolidated receipt supplies the persistent evidence paths.

## Reproduction

With the locked compilers and pinned QEMU available, build through the
ordinary runtime target and run the dedicated campaign:

```sh
make disk-init-runtime
make test-disk-init-mprotect-runtime
```

`DISK_INIT_RUNTIME_OUTPUT`, `DISK_INIT_MPROTECT_RUNTIME_TEST_OUTPUT`,
`QEMU` and `QEMU_BINARY` select the runtime, new evidence directory, launcher
and actual binary. The direct interface for an already built runtime is:

```sh
python3 -B tests/test_disk_init_mprotect_runtime.py \
  --runtime-report /absolute/runtime/report.json \
  --qemu /absolute/qemu-launcher \
  --qemu-binary /absolute/qemu-system-x86_64 \
  --output /absolute/new-mprotect-evidence
```

Keep the compiler and filesystem tools on the configured toolchain PATH.
Use a fresh output directory. A development `--smoke` selection does not
qualify the full four-boot matrix. The ordinary native host campaign can
also be reproduced with `make test-native-disk-init-anon-coordinator`; its
arithmetic terminal doubles must not be counted as guest hardware evidence.

## Remaining limits

The passing campaign performs normal reads from RO mappings and accesses
NONE mappings only after restoring a present permission. It intentionally
executes **zero hardware permission faults**. It qualifies published
permission bits and the normal content lifecycle, not a fault-recovery
mechanism. Active-owner QMP snapshot qualification remains false because
these guest programs are observed after releasing all anonymous owners.

Those limitations describe this lifecycle campaign. The subsequent
[permission-fault qualification](native-disk-init-mprotect-faults.md) uses
the same image for four deliberate RO-write/NONE-read faults, with exact
fault/stop records and nine live-owner snapshots. Its 20 new boots and 456
syscall/return pairs include 16 default-callback regressions; the 60 boots
above are not counted again. This adds finite enforcement evidence while
leaving recovery, signals and general faultable usercopy unqualified.

The runtime still uses one BSP, a fixed 64-page anonymous window, a fixed
4,096-byte VFS user-copy window and the original six-frame initial image.
Executable protection, general usercopy, demand paging, shared mappings,
`brk`, `fork`, multi-process address spaces, scheduling, SMP and release of
the six initial frames remain outside this increment. The existing loader
aliases are retired before the initial user program runs; permission changes
do not recreate them. No result here establishes whole-Linux compatibility.
