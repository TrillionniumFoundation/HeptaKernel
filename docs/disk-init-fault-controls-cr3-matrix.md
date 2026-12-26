# Runtime102 CR3 refusal consumer adapter

The fault-controls candidate has an additive entry point for the existing
`test-disk-init-cr3-refusal` workflow target. It runs the complete unchanged
original CR3 observer on two explicit static caller variants of the verified
102-object runtime. The original native object files, exported functions,
physical layout and every image byte outside one declared operand remain
bound to the candidate.

## Closed four-boot campaign

| Caller variant | Supplied expected root | Supplied physical width | Native refusal status | Boards |
| --- | --- | ---: | ---: | --- |
| `stale-expected-root` | Original `pml4 + 4096` | 32 | 9 | PC, Q35 |
| `invalid-physical-width` | Original `pml4` | 31 | 6 | PC, Q35 |

Each boot retains 64 MiB RAM, a readonly 1 KiB-block ext2 disk, no module,
one CPU, the original ordinary `a` user stimulus and a 180-second timeout.
There are four new program assemblies and four new guest executions. Each
case must record one native CR3 refusal, zero user syscalls and zero completed
user returns. The required native refusal count is four.

The existing target is selected from `requested_runtime_targets` in the current
`.github/workflows/native-ext2-vfs-syscall.yml`. Its real recipe in
`tools/disk_init_runtime.mk` must invoke `tests/test_disk_init_cr3_refusal.py`.
Both files and the complete current 83-target inventory are captured. Four
boots cover one workflow target; these are different units of coverage.

## Candidate, original observer and static image roles

The adapter first runs the existing candidate-aware selector and the retained
candidate's complete verifier. That verifier checks the separate original
101-object report with its original verifier. The CR3 observer is loaded from
the retained baseline source directory and must have exactly the same bytes
as the reviewed observer in the adapter checkout. Its case catalog, support
module and exact caller argument source block are checked. Cached modules
from another source root are refused.

The original `observe` and `argument_bytes` functions are reused without
replacement. The original consumer main and original assembler/linker variant
builder are not run. That older builder targets the 101-object image; the
new adapter instead derives each static variant from both exact files of the
verified 102-object parent.

For each ELF64 linked image and ELF32 boot image, the adapter checks the
complete original symbol inventory and the 32-byte argument sequence. The
following five-byte direct call must still target
`native_disk_init_paging_activate`. The argument sequence and call must lie
outside every native object's text extent. Only bytes 15 through 18 of the
argument sequence may change for the expected-root displacement; only bytes
28 through 31 may change for the physical-width immediate. The returned byte
array keeps every other byte of the complete ELF file unchanged, including
unallocated sections, symbol records, metadata and headers.

ELF32 represents absolute symbols at 32 bits. In particular, the candidate's
absolute `HIGH_ALIAS = 0xffff800000000000` has value zero in the original
converted ELF32. The reader permits that width conversion only for `SHN_ABS`
symbols, records every such conversion and keeps every section-relative
address exact. It does not alter symbol records or normalize image bytes.

After derivation, the candidate's full native-image binder rechecks all
102 original object identities, complete relocated text, 130 original native
call relocations, exported symbols and retained metadata against both new
image files. The original physical graph is reread from the derived ELF64
and must equal the parent graph. Each variant's report records its parent
image identity, exact changed byte addresses, whole-file comparison extent,
new image receipts and freeze time.

These are test-only callers. Reports explicitly keep
`standard_caller_binding_claimed: false`, `native_implementation_changed: false`,
`new_native_compiler_executions: 0` and `new_boot_assembler_executions: 0`.
Static operand derivation does not count as a native compilation or execution.
No guest memory or live CPU control state is modified by the host.

## Complete observations and saved replay

The unchanged observer checks admitted loader memory, initial PMM state and
the six allocated user frames before refusal. It compares the complete
phase-2 runtime diagnostics and native CR3 status, original paging graph,
loader-alias retirement state, all uncalled descriptor/context/page owners,
disabled timer and stop state. Fifteen unpublished roots, the whole initial
frame/VFS/process context and complete device reservations remain unchanged.

The guest's live CR3 must remain the original `pml4`; the stale expected root
must never be activated. The captured CR0, CR2, CR3, CR4, EFER, IF/DF, privilege
level, selectors, stack and final halt address must match the original
observer's contract. The debug message identifies exactly phase 2 and the
selected refusal status. Device initialization and snapshot calls remain
zero. Every immutable loaded byte is compared with the explicit variant,
and the entire backing disk must remain unchanged.

The existing candidate matrix reader binds exact QEMU arguments, image and
stimulus receipts, actual linked syscall table, launch state, stopped
snapshot timing, every dump, CPU/PIC read and complete QMP journal. Program
and disk creation must follow the frozen variants and precede the actual
machine launch. Both retained fixture manifests are checked against the
case report.

Saved replay rederives both variants from the original parent, compares the
complete files, rechecks all native objects and the physical graph, and runs
the unchanged complete CR3 observer for all four stopped machines. Temporary
replay directories receive copies of the captured logs; original dumps and
their exact receipts remain the observation inputs. Original artifacts,
source snapshots, tools and both runtime report roles are reread and preserved.
Saved replay adds zero guest, compiler or privileged host executions.

## Commands

Run the local controls, which require Python and GNU binutils:

```sh
make -f tools/disk_init_fault_controls_cr3.mk \
  test-disk-init-fault-controls-cr3-unit
```

Run the entire campaign in a fresh Python process and a new output directory:

```sh
python3 -I -S -B tests/test_guest_disk_init_fault_controls_cr3.py \
  --runtime-report /absolute/runtime102/report.json \
  --qemu /absolute/qualified-qemu/run-qemu \
  --qemu-binary /absolute/qualified-qemu/usr/bin/qemu-system-x86_64 \
  --output /absolute/new-runtime102-cr34
```

Replay the saved campaign:

```sh
python3 -I -S -B tests/test_guest_disk_init_fault_controls_cr3.py \
  --verify-report /absolute/new-runtime102-cr34/report.json
```

The make equivalents are `test-disk-init-fault-controls-cr3` and
`verify-disk-init-fault-controls-cr3`, with variables
`FAULT_CR3_RUNTIME_REPORT`, `FAULT_CR3_QEMU`, `FAULT_CR3_QEMU_BINARY` and
`FAULT_CR3_OUTPUT`. The CLI accepts no case subset, smoke mode or abbreviated
role arguments. It requires the pinned QEMU 10.0.13 executable identity.

## Local validation and remaining gates

Eight local control tests pass. An independently assembled inert caller
provides the original argument sequence and a three-byte inert stub. The
test independently assembles both source-level refusals, converts all three
ELFs to ELF32, then requires each derived ELF64 and ELF32 to equal its
independently linked counterpart in every file byte. It reproduces the
high absolute-symbol conversion and refuses narrowed real addresses,
changed original opcodes, displacements, call targets, symbol geometry,
native-text overlap and incomplete or promoted campaign reports.

These fixture files are never executed. The controls claim zero native HIA
compilations, privileged host calls or guest executions. A future complete
passing actual four-boot run and its saved replay are required before
`full_cr3_4_matrix_qualified` can be true. All reports keep
`runtime_qualified: false`, `full_runtime_consumer_matrix_qualified: false`,
`default_profile_changed: false` and whole-Linux acceptance `HOLD`.
The remaining original consumers, normal caller acceptance, general recovery,
initial-frame release, scheduling/SMP and default promotion remain separate
obligations.

## Actual runtime102 result, 2026-12-26

All four original refusal cases passed on `pc` and `q35`: stale expected root
returned status 9 and invalid physical width returned status 6 on both machines,
without changing CR3. There were no syscalls, device-initialization calls or
snapshot-provider calls. Producer replay and a separate fresh-process replay
both passed with zero added guest, native-host or compiler executions.

The authoritative successful job `1a2b48cfeb0-d253-35a49` used frozen commit
`cd57ef72f268b0319f4320ae24e809f6dbce03b5` and exited zero after
315.15974314999767 seconds. Its 4,251,967-byte aggregate has SHA-256
`1a5b40e750a5993711fbaf95d303ee5fd879460c7367327a3cd59c701e49dcd7`.
Earlier unsuccessful attempts remain separately recorded and receive no
successful-campaign credit. Exact cases, ELF derivations, source/log identities,
process states, retained failures and both replay receipts are published in
[`validation/runtime102-cr34-20261226`](../validation/runtime102-cr34-20261226/README.md).
Broader qualification gates remain false and whole-Linux acceptance is `HOLD`.
