# Runtime102 loader-alias refusal consumer adapter

The fault-controls candidate has an additive entry point for the existing
`test-disk-init-loader-alias-retire-refusal` target. It retains the complete
original observer and its two caller cases while selecting the verified
102-object runtime explicitly. Original native objects, source roots and
baseline report identities remain distinct from the new caller variants.

## Closed four-boot campaign

| Caller variant | Request | Native calls per boot | Final status | Alias state | Boards |
| --- | --- | ---: | ---: | --- | --- |
| `unaligned-request` | `paging_request + 1` | 1 | 6 | Original loader aliases retained | PC, Q35 |
| `occupied-receipt-replay` | Original four valid arguments, repeated after success | 2 | 17 | Five loader aliases retired by the first call; occupied receipt refused by the second | PC, Q35 |

All four boots use 64 MiB RAM, readonly 1 KiB-block ext2 media, no module,
one CPU, the original ordinary `a` program and a 180-second timeout. The
required totals are six native retirement calls, two successes, four refusals,
statuses `[0, 6, 17]`, zero user syscalls and zero completed user returns.
Twenty-four user pages remain allocated across the four independent machines;
zero pages are freed. The observer compares 81,920 initialized code/data bytes
and retains four opaque stack pages before their initializer.

The driver verifies the target's actual recipe in `tools/disk_init_runtime.mk`
and its membership in `requested_runtime_targets` from the current
`.github/workflows/native-ext2-vfs-syscall.yml`. The complete current inventory
has 83 targets. This four-boot campaign covers one target.

## Two explicit static derivation methods

The unaligned-request variant changes only the first LEA's signed displacement
from the original `paging_request` address to `paging_request + 1`. The entire
original 42-byte argument/call/guard sequence is checked first: four full-width
addresses, the direct native coordinator call and the full 64-bit refusal
guard. Both ELF64 and ELF32 files preserve every byte outside the four-byte
displacement. Their symbols, section layout, native text and complete physical
graph remain unchanged. Absolute `SHN_ABS` values follow the original ELF32
width conversion, including `HIGH_ALIAS`; section-relative addresses remain
exact.

The occupied-receipt case uses the exact original source insertion from
`tests/test_disk_init_loader_alias_retire_refusal.py`. It inserts a genuine
second 42-byte argument/call/guard block after the first success guard and
before anonymous-memory initialization. Each block supplies the same four
valid addresses and tests the full 64-bit returned status. HIA retains sole
ownership of count and status publication.

This second variant performs one boot assembly, one link and one ELF32
conversion with the retained runtime build tools. It links all 102 original
native object files without recompiling any HIA component. The bootstrap
object, original linker script and 102 native inputs are passed through the
existing fully sealed memfd mechanism; all original file bytes are reread
before those descriptors close. The complete command journal binds all
104 inherited descriptors to the corresponding linker arguments and retained
input hashes. This extra assembly is recorded separately from the four fresh
user-program assemblies.

Relinking may move readonly code and change its address relocations. The
complete original native object identities remain fixed, and the candidate's
full native-image binder validates every relocated text byte, exported symbol,
all 130 native call relocations and metadata against both final images.
The complete new bootstrap object is also bound to both final images. Initial
`.data` and `.bss` bytes, resident mutable roots and physical reservations must
equal the parent. The derived physical graph is reread, and the original
call, boot-policy, stack and anonymous-start transports are checked at their
new addresses. The fault-controls helper retains its explicit direct call.

Both variants rerun all four original candidate stack proofs—boot, fault,
syscall and callback—with the complete 102-object inventory. The unchanged
original caller has 26 assembly call sites; the occupied-receipt variant has
27 because of the explicit additional call. Every variant has its own image
identity, frozen timestamp, caller binding and scope. No host command modifies
live guest memory or CPU control state.

## Original observer and evidence roles

The existing candidate-aware selector verifies the retained runtime102 report
and the separate original101 report through their original verifiers. The
loader-alias observer is loaded from its retained baseline pathname, and its
bytes must equal the reviewed implementation. Its case catalog and source
anchors must match. The old main and 101-object variant builder are not run;
no observer or validator function is replaced.

The complete original observer checks the phase-8 diagnostic state, final
retirement call count and status, full retirement receipt, complete page-table
state, initial PMM ownership and six user frames. The unaligned case preserves
all loader aliases. The replay case preserves the first success receipt and
retired entries while recording the second refusal. CPU control state,
same-root CR3, IF/DF, selectors, stack, final halt address and exact debug
message remain bound to the original contract.

The observer compares the initialized code and data pages, entire ELF envelope,
startup request, untouched future roots, unused user-context request, whole
imported VFS/process state, complete disk snapshot, device context and final
DMA state. It also checks the readonly backing disk in full. Final CR3
equality is not recorded as a direct observation of cached TLB state or a
measured CR3-write instruction count.

Every machine is bound to its exact variant, user program, disk, board,
RAM, media mode, timeout, launch receipt, stopped dump inventory and CPU/PIC
snapshots. The existing strict QMP reader accounts for the whole journal.
Source snapshots and both image variants freeze before program creation;
program and disk creation precede the actual launch.

Saved replay reruns the original complete observers on the retained dumps,
checks all immutable receipts and original manifests, rederives the unaligned
images, verifies the replay source insertion and sealed-input command journal,
and reruns complete native bindings and all four stack proofs for each variant.
It preserves the original artifact inventory. Replay executes no new guest,
assembler, linker, converter, HIA compiler or privileged host function.

## Commands

Local controls require Python and GNU binutils:

```sh
make -f tools/disk_init_fault_controls_alias.mk \
  test-disk-init-fault-controls-alias-unit
```

Run all four cases in a fresh process and new output directory:

```sh
python3 -I -S -B tests/test_guest_disk_init_fault_controls_alias.py \
  --runtime-report /absolute/runtime102/report.json \
  --qemu /absolute/qualified-qemu/run-qemu \
  --qemu-binary /absolute/qualified-qemu/usr/bin/qemu-system-x86_64 \
  --output /absolute/new-runtime102-alias4
```

Replay the saved result:

```sh
python3 -I -S -B tests/test_guest_disk_init_fault_controls_alias.py \
  --verify-report /absolute/new-runtime102-alias4/report.json
```

The make equivalents are `test-disk-init-fault-controls-alias` and
`verify-disk-init-fault-controls-alias`, with variables
`FAULT_ALIAS_RUNTIME_REPORT`, `FAULT_ALIAS_QEMU`, `FAULT_ALIAS_QEMU_BINARY`
and `FAULT_ALIAS_OUTPUT`. The CLI accepts no subset, smoke mode or abbreviated
role arguments. It requires the pinned QEMU 10.0.13 executable identity.

## Local validation and remaining gates

Nine local control tests pass. Independent inert ELF fixtures cover the original
caller, unaligned request and repeated call in ELF64 and ELF32. The operand-only
derivation must equal the independently assembled unaligned source in every
file byte. The repeated source insertion must equal an independently authored
second call block, with both complete actual machine-code sequences checked.
Negative controls cover all four argument instructions, call displacement,
full-width status guard, native-text overlap, ELF32 real-address truncation,
duplicate source anchors, wrong call counts, incomplete campaigns, hidden
boot-compilation counts and unsupported reclamation or runtime promotion.

Those fixtures are never executed. Local controls add no native HIA or guest
execution credit. Only a complete passing actual four-boot campaign and saved
replay can set `full_alias4_matrix_qualified`. Reports retain
`standard_caller_binding_claimed: false`, `runtime_qualified: false`,
`full_runtime_consumer_matrix_qualified: false`, `default_profile_changed: false`
and whole-Linux acceptance `HOLD`. The remaining original consumers, normal
caller acceptance, initial-frame release, general recovery, scheduling/SMP and
default promotion remain separate obligations.
