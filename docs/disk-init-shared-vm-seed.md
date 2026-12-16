# VM v2 pre-init seed: inactive source component

This component fills a concrete missing producer step: it derives the shared
initializer's two accepted load ranges from the same complete immutable ELF
image and prepares v2 configuration in a fresh default-boot owner allocation.
It does not initialize PMM ownership, either live book, brk64 or the publication
record. Those operations remain with the existing shared initializer and its
actual providers.

The export is `native_disk_init_shared_vm_seed(image:readbuf, owners:mutbuf,
initial_address_ceiling:u64)->u32`. It occupies five machine argument words,
declares read/write/trap, and has no imports or privileged operations.
This is an inactive source artifact, with no native or source-model entry
execution attributed to its author.

## Exact inputs from the current boot

The pinned exec-start source places the ELF allocation at `startup+1256`
(`elf_file`) with capacity65536. Its actual file size is recorded at
`runtime_state+160`. Both exec preparation and page construction use this
size to select the actual image prefix. A future seed caller must pass that
same stable prefix, length176..65536; capacity is not a substitute for actual
file length or image identity.

The mutable root is exactly `system_context[0:65600]`. Its context occupies
0..40960, pool40960..53248, paging header53248..53312 and retained claim
53312..65600. The source validates the original v1 configuration predicates
without removing any, plus the fixed contiguous owner-envelope checks already
used by the v2 coordinator. Numeric pointer fields do not authenticate the
actual caller pointer: the future boot binding must establish that relation.

The scalar ceiling is an absolute virtual byte address in the inclusive range
0x40008000..0x40048000. It is not a DATA soft-limit byte count, not a derived
permission and not an infinity-aware RLIMIT value. The component does not
invent a process resource limit.

## Admission and refusal

The order is exact shape, v1 configuration and envelope, fresh zero intervals,
original whole-image ELF admission, original fixed header, original accepted
LOAD layout, range derivation and ceiling admission. The original ELF refusal
codes1..13,64 and65 are retained. Component shape/configuration/nonempty/ceiling
refusals are128/129/130/131. Success0 means seed prepared only.

The current default boot and prior startup owners leave these context
intervals entirely zero:

| Offset | Length | End |
|---:|---:|---:|
| 256 | 3840 | 4096 |
| 8192 | 32768 | 40960 |

These intervals include publication128, all new brk/receipt/publisher scratch,
both live books, both staged books, shadow space and both anonymous tables.
Official PMM metadata4096..8192 is deliberately excluded and preserved. The
pool, paging header and retained claim are outside the scanned intervals and
remain unchanged. This is a fresh-boot operation; it refuses a live or
previously used v1 context rather than treating it as a hot conversion.

All ordinary refusals occur before the sole write phase. Every byte of the
complete65600 mutable root remains unchanged on refusal. The immutable image
is never written. As with the fixed view profile, resident roots, stable input
and exclusive/disjoint mutable ownership are external prerequisites.

## Exactly120 output bytes

Successful output changes only `[0,16)`, `[184,248)` and
`[1168,1208)`. Each destination byte is written exactly once.

The v2 fields at184,192,200,208,216,224,232,240 become
752,8736,16928,2048,24576,0x40008000,0x40048000,5184.
Reserved word248 stays zero. The four range words at1168 come from the
accepted image's actual p_vaddr and p_memsz fields at80,104,136,160; they are
not treated as observations obtained from reserved storage. The full-u64
ceiling is written at1200. Version2 and magic`HKVMC002` are the final two
word writes, with magic last. Bytewise publication is not atomic.

Publication128 at256, global epoch360, heap_live368, brk64 at752 and both
live books remain zero after this entry. A valid v2 configuration is therefore
not a valid live v2 publication. A repeated seed is refused because its strict
v1 configuration gate no longer matches.

## Relation to the existing v2 initializer

A future boot sequence can call this seed after the existing successful
fetch/prepare/pages/alias-retirement chain and before the shared anonymous
initializer. The seed is source-only; no such call is installed here.

The existing shared initializer stages the original official metadata,
constructs generation1 anonymous and heap books, and invokes original brk_init
into private state1216. It checks the retained pool and claim against the full
5184-byte staged owner union. Only after real initial publisher success does
it copy official5184 and brk64, then publish v2 state with anonymous/heap/global/
byte generations1 and heap_live0. Seed success does not stand in for any of
these operations or authorize a fake publisher result.

Subsequent mapping changes must commit the complete union and advance the
selected book plus global epoch. Heap-only transitions preserve anonymous
parity/history; byte-only brk changes advance only the byte-state epoch.
The existing v2 coordinator already spells out those rules. Its physical
qualification remains a separate gate.

## Lineage and conditional checks

Ten helpers are copied byte-for-byte: eight ELF/accounting helpers including
the original writer, plus original numeric/disjoint predicates. Three
read-only helpers are adapted only by function name, read-root capability
to a mutable-root read, and matching reader target. Reversing those transports
must recover their complete original bytes.

The author also normalizes the v2 configuration back to v1 by reversing ten
exact literal checks and removing its exact extra-envelope conjunction.
The result must equal the full original v1 configuration body. Thus the seed
retains the old requirements, supplies exactly the new constants and checks
the extra geometry before writing; it does not weaken v1 to accept two
versions.

The generated source is parsed by the unchanged pinned bounded source parser,
loaded from its same verified Python bytes without cached-import lookup.
No HIA entry is interpreted by the author. Source counts are
15 functions, 85 blocks and
933 statements, with
114 internal call sites. Source SHA256:
`386827d27d1348e06662ff5b9ba66661fe0471d503868f9e34a78b8aaee56e8b`.

This is a conditional source argument and grammar/type check, not native
machine or compiler correctness. Complete effect inference is not claimed.

## Remaining migration components

Old default v1 assembly, configuration, frame, usercopy and validators remain
unchanged. A separate inactive v2 VM frame must route9/10/11 to shared anonymous
operations and12 to shared brk. A separate v2 usercopy frame must select the
shared planner and transfer, retaining request64/plan192/owner65600 views.

The original path selector excludes the heap window: its first upper bound is
0x40008000. The v2 copy must extend that bound to0x40048000, after which the
shared planner checks actual initial/heap ownership and holes. Merely renaming
provider symbols would leave heap paths unreachable. Plan192 keeps its layout
but uses v2 magic/version and global epoch at56; request64 remains v1 with
reserved40/48/56 zero.

Boot call bindings, explicit region names within existing padding, whole
caller stacks, actual PMM/publication/zeroing/usercopy effects, process/MM
authority, limits and lifetime/guard producers are separate work. Nothing in
this source enables syscall12 or claims full Linux acceptance.
