# Production HIA paging configuration: 103-object composition

This version adds the cold paging-header initializer to the complete production
runtime that already has native anonymous-state configuration. The new builder
is `tools/build_disk_init_paging_config_runtime_v1.py`; it consumes an intact,
verified 102-object build and the separately qualified paging component. It
does not change the default build entry, compile another HIA object, or run a
guest. Runtime execution and full Linux acceptance remain separate gates.

## Input and output contract

The builder accepts a baseline 102-object `report.json`, the paging component
report, its saved semantic replay, and a new output directory:

```sh
python3 -I -S -B tools/build_disk_init_paging_config_runtime_v1.py \
  --baseline-report /absolute/runtime102/report.json \
  --config-report /absolute/paging-native/report.json \
  --config-replay-report /absolute/paging-native-replay.json \
  --output /absolute/fresh-runtime103
```

Set `TMPDIR` to an existing task-specific directory before invoking the builder.
The output must be outside the source checkout and must not already exist.
The verifier uses `--verify-only /absolute/fresh-runtime103/report.json`.
Each verification checks the unchanged baseline through its own 102 verifier;
it never submits a 103 image as a 102 image.

The independent build schema is
`heptakernel.disk-init-paging-config-runtime-build.v1`. Its report records the
exact baseline, component and saved replay identities; source snapshots; the
103-object inventory; linker and assembler receipts; both final images; and
all retained and new proofs. A successful composition reports `BUILT`,
`runtime_qualified: false`, zero new HIA compiler invocations, zero native
subject calls, and zero guest executions.

## Native owner and actual caller

`native_disk_init_paging_config(header, phase, request)` uses three disjoint
buffer views, passed in six machine words. Their exact lengths are 64, 8 and
40 bytes. The phase view is the actual `runtime_state + 16` slot. The caller
invokes the initializer after successful memory admission/start, when that
slot is 2, and before the original paging coordinator's first read.

The read-only five-word request is
`[paging_request, pml4, user_first, __kernel_end, 1]`. The HIA owner checks
the full phase and version words, bounded page-aligned numeric extents,
pairwise separation of the header, six paging-table pages and two copy pages,
and every byte of the initially zero header. Only success writes the eight
words `[3, 0x100000, __kernel_end, pml4, 0, 0, 0, user_first]`.
The component does not infer actual buffer addresses from these numbers.
The final ELF binding proves that the declared values equal the actual caller
pointers and symbol addresses.

The frozen native qualification contains 628 production calls and nine
compiled incorrect variants, including high-bit phase, wrap, overlap, first
and last byte, and publication errors. Its independent saved-data reader
checks 141,548 complete before/after bytes. The builder executes that frozen
reader in a separate process and requires its entire result to equal the
saved replay. This keeps the reader's permanent execution-denying audit hook
out of the process that must subsequently assemble and link.

## Retained code, metadata and ELF bytes

The first 102 inventory entries retain their order, paths and complete raw
object hashes. Entry 102 appends the qualified paging object without
recompilation. Its sole export has ordinary disjoint ABI parameters
`[7, 6, 6]`, six machine argument words, result 1, effects 14 and contract 1;
it has no imports or relocations.

The linker keeps the existing anonymous-configuration ABI in
`.hia.anon_config`, routes the new complete ABI into
`.hia.paging_config`, and retains the original ordinary and other HIA
metadata sections. Every retained section is compared for complete content,
size, type, flags and alignment in both ELF64 and converted ELF32 images.
No metadata records are omitted or disguised as the old ordinary graph.

The original 101-object byte binder remains in use. The original anonymous
configuration binder separately binds that object's entire native text and
metadata, and the new object receives the same complete binding. All 103
native regions are pairwise disjoint; the previous 102 regions preserve
their relative physical order. The added object need not be physically last:
GNU ld's explicit metadata selectors can affect text placement. The complete
bootcall aggregate extends to 103 objects while retaining its three
contributors, 2,656 metadata bytes, eight records and five external sites.
The timercall inventory remains 99 objects.

## Transport and stack proofs

The new binding retains the full anonymous configuration proof and all
122,880 bytes of initial system context. Its sole context change from the
102 version is the paging header at offsets 53,248 through 53,311, which now
starts at zero. The namespace, anonymous state, claim storage and all other
initial bytes remain fully checked.

Eight complete function derivations are inverted against their frozen source
bodies. These explicitly propagate the new memory-start continuation through
paging-start, PMM, user-memory claim and alias-publication checks. No old
validator globals are patched, and no actual ELF bytes are normalized.
The original 25 assembly call bindings and the two configuration calls are
checked against their real targets. The whole allocated text is checked
against actual PT_LOAD bytes. Both configuration requests, all full-width
failure guards, writable roots and active stack exclusions are bound to the
final images.

The unchanged boot, fault, syscall-exit and callback-finish stack provers run
on those actual 103-object images. The boot graph must reach both configuration
exports; all four configured capacities must satisfy their existing proofs.
The independent ELF refusal controls and the production execution campaign
consume this new schema and exact images. Their outcomes are not inferred
from successful composition, source inversion, archive readback or earlier
102-object execution.
