# Native descriptor publication for disk-init

`src/disk_init_descriptor_tables.hepta` constructs the default runtime's
256 IDT gates, 104-byte TSS and final GDT descriptor fields in native HIA.
It replaces the fixed descriptor construction policy in the assembly boot
bridge. The subsequent [IDTR and task-register activation](native-disk-init-activation.md)
uses the unchanged native HIA activation owners. The initial 32-bit CPU
handoff, mode switch, early supervisor map and immediate CR3 reload remain
explicit architecture code.
This owner does not implement a general descriptor manager, interrupt
service, live table replacement or a full Linux kernel.

## ABI and boot placement

The ordinary `hepta.hia.program.link-views.v1` export is
`native_disk_init_descriptor_tables(request, tables, gdt) -> u32`.
Its three external roots must be resident, stable and pairwise disjoint.
The caller binds their actual addresses to the immutable request; the HIA
buffer interface does not authenticate physical addresses by itself.

| Root | Exact bytes | Contents |
| --- | ---: | --- |
| `request`, read-only | 2,128 | Ten little-endian u64 fields and 256 interrupt/trap targets |
| `tables`, mutable | 4,200 | Contiguous IDT (4,096 bytes), then TSS (104 bytes) |
| `gdt`, mutable | 72 | Existing nine-entry bootstrap GDT |

The request fields, in order, are version 2, kernel start, kernel end,
GDT physical address, IDT physical address, TSS physical address, fault-stack
bottom, fault-stack top, IRQ-stack bottom and IRQ-stack top. The header is
80 bytes; the 256 target addresses start at offset 80.

The kernel starts at `0x100000` and ends on a page boundary at or below
`0x3ff000`. All GDT, IDT/TSS, 16 KiB fault-stack and 256 KiB IRQ-stack extents
must fit inside that image and must be pairwise disjoint. The GDT and both
stacks require 16-byte alignment; the IDT requires page alignment. The supplied
TSS address must be exactly IDT plus 4,096. Fault-stack top must be bottom
plus 16,384; IRQ-stack top must be bottom plus 262,144.

The separate [PMM-backed user stack](native-disk-init-user-memory-claim.md) does not
replace either privileged stack. Its user virtual address remains
`0x40002000`; TSS.RSP0 still selects the resident IRQ stack on CPL3 entry,
and IST1 still selects the resident fault stack. This constructor's source,
request and descriptor publication contract are unchanged by that consumer.

Every trap target must fall inside the numerical kernel-image extent.
The final-image caller must additionally bind each target to its actual
linked executable label: `native_disk_init_irq_user` for vector 32 and
`trap_N` for every other vector. A numerical range check alone cannot
establish that a supplied address names executable code. The immutable
request itself must not overlap either mutable root, active stacks or other
writable kernel roots.

The bootstrap supplies the initial GDT needed for protected mode and long
mode. The HIA owner runs after entry into 64-bit mode with CS selector
`0x18`, SS/DS/ES selector `0x10`, a resident stack and interrupts disabled.
The IDTR and TR for these new roots remain inactive until publication
returns successfully. No NMI, exception handler, other processor or device
may observe partially written descriptors. A single BSP and IF=0 alone
do not establish this exclusion.

## Admission and publication

Before its first store, the owner checks the complete request, all 256
targets, all 4,200 initial IDT/TSS bytes and all nine GDT entries. IDT/TSS
bytes must be zero. The GDT must match the documented bootstrap skeleton;
hardware Accessed bit 40 may already be set in entries 1, 2 and 3 because
the mode transition loaded those descriptors. No other bit is ignored.

On success the owner publishes these fields:

| Object | Published policy |
| --- | --- |
| IDT vector 32 | Direct native IRQ target, selector `0x18`, IST 0, type attributes `0x8e`, all reserved bits zero |
| All other IDT gates | Actual supplied trap address, selector `0x18`, IST 1, type attributes `0x8e`, all reserved bits zero |
| TSS RSP0 | The supplied dedicated IRQ-stack top |
| TSS IST1 | The supplied fault-stack top |
| TSS I/O-map base | 104, immediately after the 104-byte TSS |
| GDT entry 1 | `0x00af9a000000ffff`, the 64-bit kernel code descriptor used by SYSCALL |
| GDT entries 4 and 5 | Available 64-bit TSS descriptor, exact supplied base, limit 103, access byte `0x89` |
| Other GDT entries | Preserved, including permitted hardware Accessed bits |

`LTR` subsequently changes the TSS descriptor to busy type `0x8b`; that
hardware effect belongs to the boot activation and guest observation, not
the ordinary host-call result. The owner neither executes privileged
instructions nor loads descriptor registers.

Stores are bytewise at this exclusive boot boundary. The complete preflight
ensures an ordinary input refusal changes no root; it is not an atomic
transaction against concurrent readers or asynchronous hardware faults.
Republishing already initialized roots is refused. The fixed initial GDT
entry 1 is no longer active when it is rewritten: CS already uses entry 3.

| Return | Meaning |
| --- | --- |
| 0 | Complete descriptor bytes published |
| 1 | Incorrect root shape; no payload access |
| 2 | Invalid version, physical layout, extent, alignment or overlap |
| 3 | Nonzero initial IDT/TSS byte or unexpected GDT state |
| 4 | At least one trap target outside the admitted image extent |

Validation order is shape, request, all targets, IDT/TSS initial state,
then GDT initial state. The machine-readable contract is
`compatibility/disk-init-descriptor-tables-abi.json`.

## Verification

The independent host campaign can compile the source with the locked
borrowed-view compiler:

```sh
python3 -B tests/test_disk_init_descriptor_tables.py \
  --compiler-dir .toolchain/link-views-compiler \
  --output build/descriptor-host-development
```

For the actual default runtime graph, use its verified report:

```sh
python3 -B tests/test_disk_init_descriptor_tables.py \
  --runtime-report build/disk-init-runtime/report.json \
  --output build/descriptor-host-runtime
```

Each output directory must be new. The two modes are reported separately;
a standalone source build does not claim execution of the integrated graph.
The version-2 standalone host campaign executes 5,466 calls: 97 accepted
publications and 5,369 refusals. It compares all 34,982,400 root bytes and surrounding canaries,
including every initial table byte, every nonpermitted GDT bit and a bad
target in each of the 256 positions. Late refusals preserve every earlier
gate. Accepted cases vary placement, target addresses and the permitted
hardware Accessed combinations. IRQ-stack extent, alignment and overlap cases
exercise the separate RSP0 allocation; complete gate comparisons distinguish
vector 32's IST 0 from IST 1 on every other vector.

Nine additional native calls use real guard pages and read-only request
pages. The shape checks are also exercised with completely inaccessible
payload pointers. Six separately compiled incorrect publishers alter IRQ IST,
an ordinary trap's IST, the RSP0 or IST1 stack, the I/O-map field or IRQ-vector
selection; complete architectural output comparison detects each one. The report retains the exact source,
compiler, native object, linked image and compressed full call traces, and
checks that loaded native text stays unchanged.

Actual `LIDT` / `LTR`, CPU descriptor state and continued disk-init execution
require the separate PC/Q35 runtime and process campaigns. Those observers
compare every final IDT gate, TSS byte and GDT field, with only the relevant
hardware Accessed changes admitted and the busy TSS type checked exactly.
The [retained timer receipt](../validation/native-disk-init-timer-20261212.json)
retains the standalone constructor report separately from integrated guests.
Those guests compare the entire 2,128-byte request, all gates, GDT and TSS in
the actual 53-object image; the timer campaign observes direct native vector-32
entry using the dedicated RSP0 stack. The host counts above establish neither
execution of the runtime's boot graph nor a whole-Linux
acceptance gate. Full Linux acceptance remains **HOLD**.

## Retained 44-object integration checkpoint

The version-1 owner entered the actual seven-object boot graph admitted by unchanged
gate24 at this checkpoint. Repeating the complete host suite against that graph passed
the same 5,409 cases and all protected-memory and compiled controls. The
44-object default image passed thirty PC/Q35 boots: twelve writable-media,
twelve read-only-media and six terminal-process cases. Each boot observes one
successful native descriptor call, all 256 gates, the entire TSS and GDT,
and the unchanged complete request. The final-image binder checks every
target against the actual executable trap labels and checks the caller's
argument/status/activation instruction bytes in both ELF encodings.

The [source-bound capsule](../validation/native-disk-init-boot-owners-20261211/README.md)
retains those executions separately from the development host qualification.
The later historical timer checkpoint contained eight boot objects and
53 total objects, including the version-2 constructor and native timer
integration. The [current runtime composition](disk-init-runtime.md#build-and-executable-identity)
also adds a separate PMM graph. Its metadata-only
[integration evidence](native-disk-init-pmm.md#executed-evidence) is the
historical 56-object image. The intervening
[single-stack composition](native-disk-init-stack-claim.md) and later
[six-page composition](native-disk-init-user-memory-claim.md) each have
57 objects and separate historical execution receipts. Current
[58-object retirement evidence](native-disk-init-loader-alias-retire.md#executed-evidence)
includes actual CPL3 IRQ delivery and stop-path regressions after the temporary
loader aliases are removed. Descriptor source, roots and version-2 wire remain
unchanged. The earlier 2,112-byte
request and its 5,409 host cases belong to the historical checkpoint; they do
not qualify the current constructor or runtime image.
