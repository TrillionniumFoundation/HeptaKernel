# Native anonymous-memory ownership reconciliation

This checkpoint qualifies a read-only native HIA guard that reconciles the
original PMM pool, the six retained initial user frames and a 64-slot anonymous
ownership book. It accepts only metadata whose occupied pages equal that
combined owner set. It supplies the PMM reconciliation boundary needed by the
separately qualified [book and shadow-table components](native-disk-init-anon-model.md).
The guard has no allocation, page-clearing, hardware-publication or syscall
side effects. Default `mmap`, `mprotect` and `munmap` integration remains open,
and full Linux acceptance remains **HOLD**.

The [qualification receipt](../validation/native-disk-init-anon-ownership-20261212.json)
records **924 actual native calls**: **446 accepted** and **478 refused**.
Every call compares all three input roots after return with their original
bytes. The campaign checks **26,937,155 complete-root bytes**, separately
reconstructs **1,826,816 bytes of accepted official metadata**, and retains
raw boundary-canary observations for all calls.

## Component and execution boundary

The export is `native_disk_init_anon_ownership` in
[disk_init_anon_ownership.hepta](../src/disk_init_anon_ownership.hepta).
Its [ABI](../compatibility/disk-init-anon-ownership-abi.json) uses
`hepta.hia.program.link-views.v1` with three `readbuf` arguments and a `u64`
result. The native ABI receives six pointer/length scalar words. Every
function has only `read` and `trap` effects. There are no mutable views,
imported providers, privileged instructions or explicit memory stores.

The closed graph contains one object and one ABI record, with no imports or
relocations. The unchanged native gate24 admits it. The pinned link-views
compiler emits the same object on two separate compilations, and the complete
87,935-byte compiled text equals the text in the shared library actually used
by the host campaign.

| Artifact | SHA256 |
|---|---|
| HIA source | `31e8e87d19032bbbf9af116315aa1d204f8be8cddd67b7715078d491cbd901cf` |
| Native object | `481c89ebaa45a113911250d4bb5ff00d420bae5f213803cb963b89183237a63b` |
| Complete native text | `e5aad83b5ad227a7fcc43a93fdd72aa6e83e8581531fdce658e58ca2f8bf4a83` |
| Loaded shared library | `425f90ada65336b925335bc9febc1525d38c573f3b92d08ec8962ad0c7c12d4b` |

The checked HIA source is authored by
[author_disk_init_anon_ownership.py](../tools/author_disk_init_anon_ownership.py).
That author emits HIA assembly with 17 functions, 291 blocks and 862
instructions; the locked native compiler emits the machine code. Python does
not execute the ownership guard in place of the native object. The Python
oracle supplies independent expectations for the actual native calls.

This is a separate component graph. The qualified default runtime remains the
58-object, 24-call loader-alias-retirement image described in
[disk-init-runtime.md](disk-init-runtime.md). The independent review rereads
all 183 source identities and both ELF images for that earlier runtime and
confirms that the new export is absent from it.

## Exact read-only roots

All records contain little-endian `u64` words. The caller supplies stable
resident roots of exactly the following lengths:

| Argument | Bytes | Meaning |
|---|---:|---|
| `pool` | 12,288 | Retained successful native PMM-initialization work |
| `claim` | 12,288 | Retained successful native six-frame claim work |
| `owner_state` | 4,640 | Complete official PMM capacity followed immediately by the live or proposed book |

The third root can be a live state or a separate staged state. Its metadata
begins at offset zero and occupies 4,096 bytes. The book begins at offset
4,096 and occupies 544 bytes; its 64 frame words begin at offset 4,128.
There is no dependency on a larger future coordinator-context layout.
All three roots remain unchanged on success and every ordinary refusal.

### Original pool

The guard checks the original `HKPMM001` publication and the pristine
`HKMA0001` metadata produced by the bounded PMM initializer. The physical
window remains `[0xc01000, 0x4000000)`, with 4,096-byte pages and at most
32 disjoint arenas.

| Pool offset | Bytes | Checked region |
|---:|---:|---|
| 0 | 128 | `HKPMM001` receipt, including window, used size, arena count, original free count and reserved words |
| 4,352 | 32 | Final count request `(2, 0, 0, 0)` |
| 4,384 | 24 | Final count reply `(0, original_free_pages, UINT64_MAX)` |
| 4,416 | `used_metadata_bytes` | Complete pristine metadata, with every admitted page free |

The public used size must be between 105 and 4,027 bytes, the arena count
between 1 and 32, and the original free count between 6 and 13,311 pages.
The receipt also checks the bounded canonical-record count, module count,
reservation-count relationship, capacity, version and reserved words.

The original initialization packet, its reply and the original firmware
record payloads are opaque to this guard. In particular, bytes 128 through
4,351 are not reinterpreted. Gaps and the capacity tail beyond the pristine
metadata's used prefix remain opaque too. The caller must bind this root to
the genuine earlier initialization result. Internal consistency alone does
not establish firmware provenance.

### Original six-frame claim

The guard retains the publication contract of
[native-disk-init-user-memory-claim.md](native-disk-init-user-memory-claim.md):
stack, code and four data frames remain distinct owners throughout every
anonymous-memory state.

| Claim offset | Bytes | Checked region |
|---:|---:|---|
| 0 | 256 | `HKUSR001` receipt with the six physical pages and six arena indices |
| 256 | 32 | Final count request `(2, 0, 0, 0)` |
| 288 | 24 | Final count reply `(0, original_free_pages - 6, UINT64_MAX)` |
| 320 | `used_metadata_bytes` | Original metadata after the six initial claims |
| 8,512 | 256 | Exact duplicate of the public claim receipt |

The receipt's sizes, counts, window, alignment, purpose, virtual addresses
and reserved words must match the original pool and six-frame ABI. Each
initial frame must belong to its declared arena and have its occupied bit
set in both the original claimed metadata and the current official metadata.
The original claimed metadata must contain exactly those six owners.

The guard does not rerun first-fit selection or authenticate how the original
claim was created. That is the caller's earlier native-call binding. It also
does not inspect the before-last-allocation scratch stage, either private
metadata capacity tail, the small gap or the final work tail. Tests vary those
opaque bytes while preserving every checked record.

### Anonymous ownership book

The book is the same 544-byte `HKVM0001` record used by the separate map and
shadow components: magic, version one, a nonzero generation, capacity 64 and
64 frame words. A zero frame means an empty virtual slot. Every nonzero frame
must be page aligned, lie within the physical policy window and be unique
within the book. A generation of `UINT64_MAX` is valid for this read-only
check; creating a subsequent generation is the map component's separate
responsibility.

A numerically valid frame can still lie in a firmware or module exclusion.
The guard therefore requires every book owner to belong to an actual admitted
arena, have its occupied bit set, and be disjoint from all six initial owners.
It does not infer membership merely from the physical range.

## Exact ownership equality

All three metadata instances are validated completely: the pristine pool
stage, the original six-owner stage and the current official used prefix.
This includes the layout magic/version, every arena offset, arena extent,
physical range, pairwise non-overlap, reserved fields, bitmap padding and
bitmap/free-count agreement. Their arena geometry must be identical. Every
byte beyond the official used prefix through offset 4,095 must be zero.

The native guard establishes unique membership for every declared initial
and anonymous owner. It checks the retained six-owner stage's per-arena counts
and requires the official per-arena free count to equal the arena size minus
the number of declared owners in that arena. Because all those owner bits are
present, unique and disjoint, count equality also rules out any additional
occupied bit.

The independent oracle uses a different formulation. It decodes the pristine
arena geometry into sets, forms the union of the six retained frames and the
nonzero book frames, constructs a new bitmap for that union, writes every
expected arena count, and packs the complete metadata from scratch. It then
compares all 4,096 official bytes, including the zero tail. An image with
internally consistent free counts still fails if it contains a missing,
extra or substituted owner.

This contract assumes that only the six initial frames and the anonymous
book own pages in this pool. Adding another allocator consumer requires
extending the owner set or partitioning the pool. The guard does not make
concurrent mutation safe; stable inputs remain a caller precondition.

## Result and refusal precedence

Statuses are returned as full-width `u64` words, including two's-complement
encodings of the negative values below. There is no output buffer or receipt.

| Status | Meaning |
|---:|---|
| `0` | The complete official metadata represents exactly the retained six frames plus the anonymous book |
| `-22` | Wrong root shape, invalid pool header or pristine metadata, invalid public claim/header/query/duplicate receipt, or invalid book admission |
| `-5` | Claimed/current metadata structure, geometry, capacity tail, membership, initial arena index, disjointness or ownership count mismatch |

The order is root extents, pool header, pristine metadata, public claim
records, then book admission. Only after those pass does the guard validate
claimed/current metadata and reconcile ownership. Malformed initial physical
values or an in-range but incorrect initial arena index therefore return
`-5`. Invalid book admission precedes a simultaneous official-metadata error
and returns `-22`. Every exercised result preserves every byte of every root.

## Actual native qualification

The host harness and independent oracle are in
[test_disk_init_anon_ownership.py](../tests/test_disk_init_anon_ownership.py).
Fixture pools come from independently authored memory records and module
exclusions. The reference constructor supplies the original claim fixture;
no native output supplies the expected official owner set.

| Measurement | Result |
|---|---:|
| Actual native guard calls | 924 |
| Accepted calls | 446 |
| Invalid-admission results (`-22`) | 91 |
| Ownership/metadata mismatches (`-5`) | 387 |
| Directed contract calls | 280 |
| Authored lifetime-snapshot calls | 644 |
| Complete read-only root bytes compared | 26,937,155 |
| Additional exact official-metadata bytes compared on accepted calls | 1,826,816 |
| Boundary canary bytes compared | 177,408 |
| Accepted states retaining all six initial owners | 446 |

Directed cases exercise the full physical window, its final pages, a pool
with exactly six pages, separated one-page arenas, 32 arenas, module and
reserved-region exclusions, all 64 book slots, nonmonotonic owner order,
opaque private bytes and public-record refusal cases. Ownership cases include
missing initial owners, missing book owners, additional occupied pages,
same-count owner substitution, collisions with initial owners, pages outside
the admitted arenas, late-arena padding and complete official-tail checks.

Four deterministic lifetimes each author 40 changes. For each step, the
native guard checks both coherent live/proposed snapshots and rejects both
incoherent intermediate combinations: new metadata with the old book, and
the old metadata with the new book. Each lifetime finishes with an empty
anonymous book and exactly the six initial frames retained. These are
ordinary host-authored ownership snapshots. No allocator runs during this
campaign, and the map/unmap labels do not represent real physical allocations
or frees.

The trace retains every before/after root and expected/observed canary bytes.
The complete-root metric counts each declared input length once per native
call, including shortened and extended shape cases. Metadata reconstruction
and canary counts are separate measurements and are not added to that total.
A subsequent independent replay checks all 924 stored calls, all four state
sequences and the source/tool/object bindings without executing any additional
native call.

## Reproduction

Use the already qualified Core and link-views compilers:

```sh
make test-native-disk-init-anon-ownership \
  HEPTA_COMPILER=/path/to/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
  DISK_INIT_ANON_OWNERSHIP_TEST_OUTPUT=build/disk-init-anon-ownership-host
```

The Python entry point can build its separate component graph:

```sh
python3 -B tests/test_disk_init_anon_ownership.py \
  --core-compiler /path/to/native-compiler \
  --views-compiler-dir /path/to/link-views-compiler \
  --output /tmp/heptakernel-anon-ownership-host
```

To reuse an already bound build, replace both compiler options with
`--build-report /path/to/native/report.json`. Output directories must be new.
The [build helper](../tests/disk_init_anon_ownership_build_support.py) binds
the source, ABI, author, compiler locks, native object, gate and loaded shared
library. The test adds its independent-reference sources and records complete
trace inputs. All source, tool and object identities are reread at completion.

## Remaining default-runtime work

A coordinator still has to invoke this guard on its actual stable or staged
state, allocate pages, authenticate each allocation, clear new pages, build
and publish mappings, and commit the matching ownership book and official
metadata in the required order. Removal must retire translations before
physical pages can return to the allocator. Default-user access, syscall
results, failure ordering, reclamation and concurrent ownership are outside
this component's qualification.
