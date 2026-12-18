# Native disk-init paging activation in the runtime

Runtime94 replaces the two assembly calls to the existing CR3 and PIC owners
with one call to `native_disk_init_paging_activate`. HIA now owns their ordering,
observation counters and complete 64-bit status publication. The architecture
terminals, page-table publisher, device setup and hardware observers retain
their original implementations.

The coordinator source is `src/disk_init_paging_activate.hepta`, SHA-256
`809d3c68b1814af514e71def086e06d16b8f147747bcb98f6cf4a8c15eea1dbc`.
Its released profile is `hepta.hia.program.bootcall.v1`, contract six. It imports
the unchanged `native_disk_init_cr3_reload` and
`native_disk_init_pic_mask_all` terminals. The coordinator contains no raw
control-register access, port I/O, address extraction or phase publication.

## Transport and sequence

The production assembly supplies five machine words:

| Register | Value |
| --- | --- |
| RDI | Address of the original `paging_reload_state` |
| RSI | 32-byte observation length |
| RDX | Expected current root, the original `pml4` |
| RCX | Candidate root, the same original `pml4` |
| R8 | Physical address width, 32 |

The argument sequence is exactly 32 bytes. One five-byte direct CALL follows,
then a nine-byte `testq` and near nonzero branch to `fatal_status`. A refusal
retains all 64 status bits. The HIA owner increments the CR3 observation before
calling its terminal, records its complete return, and calls PIC only after a
zero CR3 return. A CR3 refusal leaves both PIC observation words unchanged.
PIC's returned status becomes the coordinator's final result.

The original page-publication guard ends exactly at the coordinator arguments.
The successful coordinator guard ends exactly at device-context initialization.
The byte binder also checks the original 15-byte device clear and all 52 bytes
between that clear and the snapshot CALL: device admission, phase3 publication,
snapshot count and original snapshot arguments. It checks the snapshot target.
Thus the normal runtime binds publication, CR3, PIC, device setup and snapshot
in order, with no unbound branch between successful activation and snapshot.

`paging_cr3_reload_site` and `paging_cr3_reload_return` remain boundary aliases
for existing loader-alias lifetime proofs. They enclose the complete new
coordinator. The old direct CR3/PIC CALL labels and assembly observation stores
are absent. The runtime contains 24 assembly native CALL sites.

## Physical authority

The 32-byte observation borrow spans two existing resident roots:

| Existing root | Relative offset | Bytes |
| --- | ---: | ---: |
| `paging_reload_state` | 0 | 16 |
| `pic_mask_state` | 16 | 16 |

`paging_activate_physical_views` requires the roots' exact names, extents,
mutable kinds and adjacency. No other resident root may overlap this view;
an extra aggregate root or duplicate authority is rejected. The existing
24,576-byte `pml4` page-table allocation remains distinct, page aligned and
below the bootstrap's 6 MiB identity boundary. Both areas must belong to one
non-executable writable PT_LOAD and lie outside all four active stacks.

No storage allocation, resident root, stack extent or PT_LOAD permission is
added. The compiler's borrow contract does not establish physical ownership;
the runtime image binder supplies that evidence. The original CR3 terminal
still checks live CR3 and interrupt state. The original hardware observers
remain necessary to qualify actual translation and PIC behavior.

## Native objects and metadata

The new native layer authenticates the exact runtime93 predecessor report by
path, length and SHA-256 before parsing it. It retains the predecessor's 93
object paths and complete hashes in order, then appends one coordinator.
Both independently compiled component terminals must exactly equal the
existing CR3 and PIC provider objects, including their original
pre-rename compiler outputs. Each original terminal remains linked once.
No closed ordinary graph is added and no mixed-profile prelink gate is claimed.

The runtime image carries three original `.hia.babi` blocks in link order:

| Caller | Native object index | Metadata offset | Bytes | Records | External calls |
| --- | ---: | ---: | ---: | ---: | ---: |
| stop-start | 91 | 0 | 672 | 2 | 1 |
| activation-start | 92 | 672 | 992 | 3 | 2 |
| paging-activate | 93 | 1664 | 992 | 3 | 2 |

The complete aggregate is 2,656 bytes, eight ABI records and five external
CALL relocations. Every caller's original metadata and complete relocated text
are checked in both final ELF64 and ELF32 encodings. Historical stop and
activation binders receive this authenticated aggregate through an explicit
extension argument; their default single-layer behavior stays strict.

## Qualification gates

`test-disk-init-paging-activate-transport` copies the production argument/CALL/
guard fragment verbatim. It executes the genuine HIA coordinator with the
existing host-only C CR3/PIC observers and returns at the first device write.
It makes 368 coordinator calls and 560 controlled terminal calls: 368 CR3 and
192 PIC. Exactly 16 zero returns reach that boundary; 352 refusals do not.
The test covers complete 64-bit statuses, bit32 and bit63 refusals, counter
wrap, 184 repeated-root calls, full observation snapshots, an unchanged guarded
page-root buffer and every guard byte. Neither original privileged terminal is
linked into the host executable. It performs no page publication, device I/O
or guest execution.

`test-disk-init-paging-activate-binding` requires 98 rejected controls:

- Three predecessor path, size and digest controls.
- Forty-five transport byte, symbol and removed direct-terminal label controls.
- Sixteen complete native text, all three metadata blocks and relocation controls.
- Eighteen joint-root, permission, stack exclusion and overlapping-authority controls.
- Sixteen publication guard, device clear and snapshot handoff controls.

The historical activation binding remains a runtime93 proof with 92 preserved
objects while reporting the current runtime94 image separately. The stop,
callback, exit and fault tests authenticate each newer predecessor before
reading the historical layer. Existing paging-start and pages-start byte
controls target the new expected/candidate argument slots and full-width guard.

`test_disk_init_cr3_refusal.py` still requires both stale-expected-root and
invalid-physical-width refusals on both `pc` and `q35`. Its test-only assembly
variants change only the RDX expected-root displacement or the R8 physical-width
immediate. The observation borrow, candidate root, native coordinator and every
other allocated image byte remain unchanged. Full diagnostic state, unchanged
live CR3, untouched PIC observations, untouched device reservations and backing
disk, and complete immutable image bytes remain mandatory. These variants do
not receive the normal caller binding. The original translation and stale-root
terminal witnesses are unchanged.

The boot, fault, syscall-exit and callback-finish stack campaigns remain
mandatory. The original minimum-capacity multiple of three plus a 4,096-byte
reserve is unchanged, as are the 65,536-byte boot, 16,384-byte fault and
262,144-byte syscall/IRQ stack reservations. A static component measurement
alone does not qualify the complete boot path.

The Make targets are `test-native-disk-init-paging-activate`,
`test-disk-init-paging-activate-transport`, and
`test-disk-init-paging-activate-binding`. Their outputs are selected through
`DISK_INIT_PAGING_ACTIVATE_TEST_OUTPUT`,
`DISK_INIT_PAGING_ACTIVATE_TRANSPORT_TEST_OUTPUT`, and
`DISK_INIT_PAGING_ACTIVATE_BINDING_TEST_OUTPUT`. They use the authenticated
`native.paging_activate_report` component receipt from the runtime build.

Host and byte-binding success do not establish a complete Linux replacement,
SMP translation invalidation, recovery after activation failure or unrestricted
hardware support. Runtime94 still requires normal, process, read-only, stop,
refusal and stack guest campaigns. `runtime_qualified` remains false and
`full_linux_acceptance` remains `HOLD`.
