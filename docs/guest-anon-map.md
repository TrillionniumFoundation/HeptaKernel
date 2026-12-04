# Bounded guest anonymous mappings

This component connects real CPL3 `mmap`/`munmap` calls to runtime-discovered
physical pages, original native HIA allocation, complete shadow PTE construction
and native atomic live publication. It remains a bounded one-process, one-CPU
slice. Full Linux acceptance remains HOLD.

The guest gate requires architectural fault frames with RF set. Its first
external CI execution used Ubuntu QEMU 8.2.2 and failed that exact assertion;
the native model passed. The failure is retained in
`validation/guest-anon-ci-qemu82-failure-20261204.json`. CI now installs Debian
QEMU `1:10.0.13+ds-0+deb13u1` and checks the emulator executable SHA-256 against
the independently executed local binary. The frame assertion is unchanged;
this does not qualify the separate external-interrupt RF discrepancy.

The slice implements a single exclusively owned 64-page anonymous user window
at `0x40000000`. Supported calls use address hint zero, `PROT_READ|PROT_WRITE`,
`MAP_PRIVATE|MAP_ANONYMOUS` and offset zero. User pages are NX. Unsupported policy
is explicit `-EOPNOTSUPP`; the window limit is a bounded `-ENOMEM` resource limit.
The physical frames come from the real loader map through native HIA parsing,
discovery, initialization and the existing persistent multi-arena allocator.

The mapping ledger is 544 bytes: magic `HKVM0001`, version 1, nonzero generation,
64 slots, then 64 physical addresses. Zero denotes an unmapped slot. Nonzero
addresses are unique aligned pages in the admitted `[4 MiB,12 MiB)` window.
Admission never changes the ledger. A complete map/unmap transition validates
its expected generation and every proposed frame before writing any ledger byte.

The shadow builder validates both complete ledgers, the exact transition and all
512 old PTEs before writing the reserved inactive page. Existing A/D bits survive
unchanged entries. New entries carry present, user, writable and NX permissions.
Entries outside the 64-slot window must be exactly zero.

The privileged publisher requires IF=0, EFER.LMA/NXE, the actual CR3 and six
distinct aligned owned table pages below 4 MiB. It checks the complete parent
flags except hardware A, both complete leaf tables, physical ranges and aliases.
One compare-exchange publishes the new PDE; native same-root CR3 reload flushes
local nonglobal translations. It cannot return a refusal after a successful CAS.

The integration adapter stages allocator and ledger changes, validates every
ledger frame against a disposable allocator clone, and zeros newly allocated
frames before publishing. After successful CAS only prevalidated nonfaulting
copies of exclusively owned metadata may remain. This ordering requires one CPU,
no reentrant allocator access and trusted distinct mapped transport/storage.
It does not establish SMP, NMI reentrancy or crash-atomic publication.

Two dedicated PT pages, the image, all ledgers, PMM/staging/transport buffers and
stacks are reserved below the physical allocator lower bound. The guest observer
binds their exact linked extents and retains supervisor kernel mappings.
Bootstrap, syscall register transport, composition and hardware observation
remain explicit assembly work; this bounded slice is not the complete Linux VM.

## Wire contracts

Both Core entry points use the ordinary six pointer/length SysV argument
convention: immutable request, mutable reply and mutable state/output. Their
request/reply/output capabilities must be disjoint and valid for their declared
lengths. The native guard campaign checks the complete accessible extents.

`guest_anon_map.hepta` requires a 32-byte reply and the complete 544-byte ledger.
Phase zero takes eight little-endian u64 words: phase, Linux syscall number,
address, byte length, protection, flags, fd and offset. Reply words are internal
status, Linux result, first virtual slot and rounded page count. A successful
all-hole `munmap` returns first slot `UINT64_MAX` and count zero, and performs no
transaction. The anonymous mapping profile ignores fd.

Phase one takes phase, first slot, page count and expected generation, followed
by one physical address per page. Phase two takes just those four header words.
Each validates the full ledger, complete request, range and expected generation
before mutation. Phase one additionally checks empty target slots, valid new
frames, new-frame uniqueness and disjointness from every existing live frame.
Both transitions increment the generation without wrap; their reply is status,
new generation, first slot and count. A phase-two internal transition may clear
an empty range; ordinary admission avoids generating that no-op transition.

| Internal status | Meaning |
| --- | --- |
| 0 | Valid operation or Linux result |
| 1 | Reply extent is not exactly 32 bytes; reply and ledger untouched |
| 2 | Request extent mismatch |
| 3 | Unknown phase |
| 4 | Invalid complete ledger |
| 6 | Invalid transition range |
| 7 | Occupied target, invalid physical frame or alias |
| 9 | Stale expected generation |
| 10 | Generation exhausted |

Internal refusals preserve the entire ledger. Their Linux result is `-EIO`,
except exhausted generations return `-EOVERFLOW`. For recognized syscall
admission, unsupported policy returns `-EOPNOTSUPP`, invalid alignment/zero length
returns `-EINVAL`, and the bounded virtual capacity returns `-ENOMEM`. Unknown
syscall numbers return `-ENOSYS`.

`guest_anon_shadow.hepta` requires request length 5216, reply length 16 and output
length 4096. The request contains four u64 words (map/unmap phase, first slot,
count, expected generation), before ledger at byte 32, after ledger at byte 576,
and the current 4096-byte PT snapshot at byte 1120. Both complete ledgers must be
valid; before generation must match, and after generation must be exactly one
greater. At least one physical mapping must change. Reply words are status and
number of changed PTEs. Statuses are 1 for reply extent, 2 for request extent,
3 for output extent, 4 for ledger invalidity, 5 for transition inconsistency and
6 for stale/invalid current PTEs. Every refusal leaves the full output unchanged.

`x86_guest_anon_publish.hepta` uses six scalar u64 addresses: active root, PDPT,
supervisor kernel PD, anonymous user PD, expected current PT and candidate PT.
It returns 0 on successful CAS/flush, 6 on geometry/feature refusal, 9 on stale
CR3 or parent, 10 on invalid table content, and 16 if interrupts are enabled.
The range and disjointness checks operate on actual CPU-visible addresses. The
fixed caller owns the table pages: classifying arbitrary kernel memory as a
new table is not a capability this entry point grants.

## Real execution and independent observations

The native campaign compares 3,242 mapping-ledger calls and 1,130 shadow-builder
calls with independent Python set/state models. Sixteen deterministic histories
publish 774 complete transitions. Another 1,028 calls place exact buffers against
inaccessible start/end pages, including 982 calls with read-only state and six
inaccessible-pointer preflights. Four compiled source mutations are specifically
detected: accepting unsupported map flags, wrapping the generation, accepting a
stale live PTE, and omitting NX. The campaign compiles both sources twice with an
empty PATH, binds their complete native text to the invoked libraries, and
revalidates source, compiler and library bytes at the end.

The observer first hands the actual raw Multiboot stream to the existing HIA
canonicalizer and discovery initializer. It does not hand-pack allocator arenas.
PC with 8 MiB yields 985 allocatable pages; Q35 with 12 MiB yields 2008. The
independent host interval/set model reconstructs every initialized state byte
from those actual loader bytes and the explicit reservation records.

The normal user program executes 16 actual Linux-numbered syscalls. It maps
three pages, checks every byte is zero, fills them, rejects an unaligned unmap,
unmaps one middle byte (rounded to one page), and attempts a real user read.
The CPU must deliver a nonpresent user-read #PF with exact CR2, RIP, CS, RSP and
SS. The handler records the actual frame and uses IRET to continue. A later map
must reuse the freed middle slot and physical frame, expose only zero bytes,
and preserve both surrounding live pages. The program fills all 64 virtual
slots, observes resource exhaustion, unmaps them, takes a second real #PF,
tests an all-hole unmap and another zeroed reuse, then restores initial PMM
occupancy. The seven reserved physical pages retain every sentinel word.

Six distinct original-native refusal images cover stale expected PT, an invalid
late shadow PTE, table aliasing, IF=1, wrong parent flags, and stale actual CR3.
They stage a valid partial unmap of populated pages, then require native
publication refusal with byte-identical live PMM, ledger and active PT, unchanged
PDE/CR3 and preserved user data. A separate real-exhaustion image uses the
original allocator to hold all but two frames, then attempts a three-page map:
the third allocation fails, and no live metadata or mapping is published.
Unpublished free-frame bytes may have been zeroed during staging; existing owned
pages and live allocation state remain unchanged.

Three real modified-HIA images establish that the hardware observations can
detect defects. Removing CR3 reload makes a warmed user translation return its
old word after successful unmap. Removing physical zeroing exposes the old word
on reuse. Removing NX in the shadow builder is refused by the original native
publisher before live publication. A generic exception or timeout is never a
passing control: each requires its specific state, user stage and observed word.

The boot campaign checks 22 PC/Q35 executions, reconstructing all 140 recorded
syscall transitions and six actual page-fault frames. It binds the complete text
of all 15 original native objects through symbol renaming, final linking and
ELF32 Multiboot container conversion. It checks all 512 PTEs, complete ledgers
and PMM buffers, exact linked nonaliasing storage extents and the supervisor
root/PDPT/512 huge-page identity mappings. It also verifies every source/model/
transport input remains unchanged throughout the run.

The Linux oracle executes the `SYSCALL` instruction directly. Fourteen supported
result/byte observations are compared to both normal guests, including two real
SIGSEGV observations after unmap. Successful addresses are compared by result
category and contents, since Linux chooses a different virtual placement. The
64-page unmap oracle prepares its own independent 64-page extent. It explicitly
records two differences: Linux accepts read-only anonymous mapping, while this
profile returns `-EOPNOTSUPP`; Linux can allocate beyond 64 pages, while this
window returns `-ENOMEM`. No first-fit-address equivalence is claimed.

## Reproduction and scope

With both pinned compilers installed as described in `docs/build.md`:

```sh
make -f Makefile -f tools/guest_anon.mk test-guest-anon-native
make -f Makefile -f tools/guest_anon.mk test-guest-anon-boot
```

The dedicated push/PR workflow rebuilds both compiler pins, runs the native
model/guard campaign and real guest campaign, and preserves their complete
artifacts. The older discovery fixture is also rerun separately; its unchanged
default path retains all 18 PC/Q35 cases.

Fresh retained receipts are
[`guest-anon-native-20261204.json`](../validation/guest-anon-native-20261204.json),
[`guest-anon-boot-20261204.json`](../validation/guest-anon-boot-20261204.json), and
[`guest-anon-discovery-regression-20261204.json`](../validation/guest-anon-discovery-regression-20261204.json).
These bind the reconstructed source bytes to actual execution; the boot receipt
records QEMU 10.0.13 and the complete input manifest. CI regenerates the evidence
on its own runner and commit.

This does not implement a general VMA tree, arbitrary mapping hints, MAP_FIXED,
shared/file-backed mappings, every protection/flag, mprotect, huge user pages,
fork/COW, swap, reclamation under concurrency, multi-process ownership, SMP TLB
shootdown or the complete Linux VM syscall contract. Those obligations remain
open. Historical receipts from the lost temporary executor are not used to
qualify the reconstructed source; recovery requires fresh byte-bound evidence.
