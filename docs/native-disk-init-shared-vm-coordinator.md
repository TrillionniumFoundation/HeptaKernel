# Shared VM coordinator candidate

This component gives the version-2 anonymous/heap owner context three HIA
entries: initialization, the retained anonymous mmap/mprotect/munmap path, and
the exact ELF-anchored brk path. It is an inactive candidate. Source
reproduction, compiler admission, an ordinary host campaign, physical
publication, whole-runtime stack qualification, and runtime activation are
separate receipts.

## Source and native ownership

The author reads the complete pinned original anonymous coordinator and brk
plan sources. It applies 41 occurrence-checked edits to 10 of the original
35 function bodies, preserving 25 bodies byte for byte as HIA text. Three
private clones select the heap book or record brk transaction counters.
Two original brk validation/read helpers are retained with private definition
and internal call names. Twenty-four authored functions complete the graph;
the resulting source has 64 functions.

The native coordinator object must be rebuilt. Retained HIA bodies do not
establish byte-identical native objects. The ordinary provider objects remain
separately compiled and bound by their original source identities. The builder
selects seven ordinary objects supplying eight imported exports from provider
reports containing nine objects. The VM caller is compiled as a separate
original object. The delivered builder performs source, metadata and object
checks; it does not link or execute a transaction campaign.

The caller has three exports, each taking readbuf[12288] pool,
readbuf[12288] original claim, and mutbuf[40960] context, returning u64. These
are six machine argument words.

| Entry | Operation |
| --- | --- |
| native_disk_init_shared_anon_init | Initialize both books, ELF-derived brk state, and version-2 publication |
| native_disk_init_shared_anon_syscall | Retained normalized mmap9, mprotect10, and munmap11 behavior with shared ownership |
| native_disk_init_brk_syscall | Normalized brk12 with exact heap span and Linux-style result |

The ten imports and their exact argument/effect metadata are in
compatibility/disk-init-shared-vm-coordinator-abi.json. There are 18 source call
sites, including both parity arms where relevant. The .hia.vabi section has
13 records, contract 3, and 320-byte records. These source counts do not count
dynamic calls or prove physical effects.

## Authoritative state

The wire contract is
compatibility/disk-init-shared-vm-coordinator-contract.json. It and the frozen
compatibility/disk-init-shared-vm-v2.json are hashed by the author and builder.
The outer owner envelope is 65,600 bytes. The declared pool address must equal
context address plus 40,960, and the declared original-claim address must equal
context address plus 53,312. Configuration admission also checks complete
resident-image bounds and disjointness from the retained paging slab.
These numeric bindings do not authenticate an arbitrary caller's address
claim; stable runtime custody remains a separate prerequisite.

| Region | Context offset | Bytes |
| --- | ---: | ---: |
| Configuration / publication | 0 / 256 | 256 / 128 |
| Normalized syscall request | 384 | 64 |
| Official brk state / plan | 752 / 816 | 64 / 128 |
| Heap shadow reply / brk receipt | 944 / 976 | 32 / 192 |
| Accepted ELF ranges / byte ceiling | 1168 / 1200 | 32 / 8 |
| Private prospective brk state | 1216 | 64 |
| Heap publication request | 2048 | 1536 |
| Official combined owner | 4096 | 5184 |
| Official anonymous / heap books | 8192 / 8736 | 544 / 544 |
| Exact book transition request | 9280 | 544 |
| Staged combined owner | 12288 | 5184 |
| Staged anonymous / heap books | 16384 / 16928 | 544 / 544 |
| Before-PMM metadata | 20480 | 4096 |
| Anonymous shadow request | 24576 | 5216 |
| Anonymous page-table pair | 32768 / 36864 | 4096 each |

The combined owner is official PMM metadata plus the two unchanged HKVM0001
books. Both books have 64 logical slots and independent nonzero generations.
The original physical allocator geometry and capacity are unchanged. Both
books and the original six retained frames form one authenticated occupied
set; no duplicate ownership or extra physical capacity is implied.

The accepted current ELF profile ends at 0x40008000. The original initializer
derives minimum/current/arena-start from those accepted ranges and fixes the
64-page heap end at 0x40048000. The initial range provenance must come from
the same accepted immutable ELF. Geometry validation does not authenticate
image provenance.

Heap admission requires a valid original HIABRK01 state, this fixed geometry,
heap generation no larger than the byte-state epoch, and the exact occupied
prefix implied by the rounded current break. Heap generation one requires an
empty heap and the initial break. The official active anonymous table must
still match its own book. The actual initial/heap PT0 is checked by the
physical publisher, not observed by this ordinary serialized-state owner.

## Initialization and anonymous compatibility

Initialization requires the complete publication record, official brk state,
both books, and both anonymous table buffers to be zero. It copies the initial
PMM metadata to staging, initializes both staged books with generation one,
and calls the original initializer on private state at 1216. The staged union
must authenticate against the original claim before the retained 128-byte
initial publication packet is passed to the publication terminal. Only a
successful publication return permits copying the complete owner union and
private brk state to their official regions. Anonymous, heap, global, and
byte-state generations then start at one.

The previous anonymous coordinator rejects the new version and cannot remain
the active owner. This candidate adapts all its admission, staging,
reconciliation, and commit paths to the complete 5184-byte union. It preserves
the original map policy, PMM transition checks, partial mprotect behavior,
anonymous history fields, and parity. Heap-only transactions preserve the
anonymous generation, active-table selection, live count, last result/kind/
first/pages, and anonymous transition count.

The retained physical anonymous publisher accepts the original 128-byte
packet and does not inspect the new context version. Heap publication uses
the separately bound 1536-byte request. A heap shadow may overwrite the
inactive anonymous scratch table: the next retained anonymous shadow writes
all 512 entries before anonymous publication. Both ordinary and privileged
compatibility must be bound to these exact sources before activation.

## Brk transaction order

The brk entry first checks all root shapes, complete configuration, live
combined ownership, state/publication consistency, and the active anonymous
table. It then requires phase zero and syscall number 12. The requested
unsigned 64-bit break is read at offset 400; unused arguments are ignored.

The original planner writes the complete 128-byte plan. Query, policy
refusal, unchanged-break, and byte-only changes use the original finish
semantics. A nonempty mapping span must fit the 64-slot heap and pass both the
selected-book and global mapping-epoch exhaustion gates before any allocator,
zero, or publication call.

For a mapping change, the original finish first runs on private state at
1216. Its complete result is checked: only the byte epoch and current break
may change. Outcome zero at this preparation step affects no official state
and does not assert backend success. The caller then copies the complete
owner union to staging, allocates and requests zeroing for each grown frame,
or releases exactly the shrunk heap slots through the original PMM owner.
The original exact map transition updates the staged heap book. The staged
union, unchanged anonymous book, and exact free count must all reconcile.

The caller constructs a complete publication snapshot and asks the original
heap shadow to verify the plan and old/new books while constructing the
private heap-only table. It verifies all reply words and rechecks the entire
prospective brk state before calling the publication terminal. On a successful
publication return, only bounded copies of the already validated staged owner
and private state, plus publication/receipt counter stores, remain. There is
no fallible original-finish call after hardware publication.

## Epochs and results

The global mapping epoch is anonymous_generation + (heap_generation - 1).
Checked subtraction/addition preserves the representable pairs
(UINT64_MAX, 1) and (1, UINT64_MAX). A nonempty mapping change refuses at
global exhaustion or selected-book exhaustion before any backend call.
Readable queries, policy refusals, and no-ops do not require mapping headroom.
A byte-only change advances the original byte-state epoch while preserving
both books, global epoch, and anonymous parity. Original byte-epoch exhaustion
continues to be a normal planner policy refusal.

After trusted admission, brk returns the current break for query, refusal,
no-op, or backend failure, and the target break on success. Private receipt
status distinguishes normal answer 0, capacity failure -12, backend or
reconciliation failure -5, and mapping-epoch exhaustion -75. Untrusted root/
configuration failures return -22; untrusted live ownership/state/table
failures return -5. Invalid phase returns -22 and wrong syscall number -38,
before a new receipt is written.

All preadmission failures preserve all roots. After admission, an early
failure may change declared scratch and the inactive table, but preserves
the complete official owner union, publication, brk state, active anonymous
table, and immutable roots. The actual privileged terminal contract separately
requires no ordinary refusal after its first page-table store. Hardware
fault recovery, asynchronous observers, and atomic publication are not
qualified by this serialized-state component.

## Receipt and test boundary

The 24-word HKBKR001 receipt begins at offset 976. Its exact field order is
in the wire contract. It records old/new global, heap, free-page and byte
epochs; Linux result; private status; planned span; successful PMM operations;
zero calls/returns; publication calls/status; and unchanged/byte/mapping
commit kind.

zero_required records the admitted growth span even if capacity or epoch
gates prevent any zero call. publish_status begins at UINT64_MAX, and a
separate call counter distinguishes an uncalled terminal from the same raw
return value. Counters are written at caller-side call and validated-return
sites. They are historical data for the last admitted brk attempt; later
anonymous operations intentionally leave that receipt unchanged.

The compile-only builder binds the original initializer, plan/finish, PMM,
map, combined-ownership, anonymous-shadow and heap-shadow objects. It executes
the unchanged compiler and ordinary metadata admission gate, and verifies all
original object identities and VM-view metadata. It never calls the coordinator
or either privileged terminal, and does not compile or load the actual
publisher or zero objects. The new native transaction call campaign remains
unqualified and is not delivered by this change. Caller receipt fields and
ordering described above are source contracts, not observed transaction
outcomes. Static source checks establish neither physical zeroing nor
page-table/TLB effects.

Before runtime activation, the exact physical publisher and zero owner,
all combined-owner PMM consumers, version-2 usercopy creation/consumption,
whole-caller stack bounds, accepted-image range custody, exclusive BSP
publication conditions, and fresh runtime guest behavior still require
qualification. This component leaves runtime routes unchanged.
