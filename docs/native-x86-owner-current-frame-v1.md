# Native owner-current-frame component

The complete 28-function owner-current-frame program now compiles with the
repository's existing, separately locked kernel-profile compiler. Two actual
empty-`PATH` compiler invocations produced identical objects. All 12 declared
exports are present, and the aliased object preserves the entire 94,510-byte
machine-code section.

This component milestone is `COMPILED`. IRQ scheduling qualification is recorded
separately when its linked caller and actual execution have passed. The ordinary
runtime selection and the whole-Linux acceptance status remain unchanged.

## The two compiler-input fixes

The frozen source is
`src/x86_native_owner_current_frame_v1.hepta`, 95,522 bytes, SHA-256
`433fe50556c39b5b3b9dccf4d58f77ec9eb6a3a595455f4d047d635eaec9515b`.
It previously passed the block-local static model but was refused by the locked
native compiler. Native workspace diagnostics located two distinct causes:

1. The compiler retains its SSA-name table for the complete function. The
   original source reuses names across blocks. Its first refusal was error 38
   at source line 178, where `f2` redefines the `srcslot` block parameter.
2. After resolving SSA names, the compiler refused the first empty LF record
   at line 894, with error 45. Four exact empty records occur at lines 894,
   2046, 2064 and 2235 of the alpha-renamed input.

`normalize_x86_owner_current_frame_v1.py` assigns function-wide unique SSA names.
It retains the typed definition/use graph and CFG, preserves opcodes, types,
constants, attributes, call targets, function order, effects, labels and exports,
and records all 2,871 declaration mappings. Its exact inverse restores the
original source bytes. Reapplying the normalization is idempotent.

`admit_x86_owner_current_frame_v1.py` records the second operation separately:
removing only those four empty LF records. Its offset map restores all four
bytes exactly. It checks that every other byte and the typed graph are unchanged.
The combined transformation is therefore explicitly two reversible stages.
The original source is retained without editing.

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| Original source | 95,522 | `433fe50556c39b5b3b9dccf4d58f77ec9eb6a3a595455f4d047d635eaec9515b` |
| SSA-renamed source | 91,201 | `4df7e3806c1c30f1755342254ad589690258ffb99f775581ec10f10565c6617b` |
| Compiler input | 91,197 | `96ca08f63d9eac16ad67b7a625e0a7445c1bc4d967e97db8f2f34df3c9f3b299` |

The CLI accepts the exact frozen source identity. Same-block redefinitions,
implicit references into another block, forward references, incompatible CFG
arguments and altered inverse mappings are refused.

## Locked compiler and complete object

The local qualification used a clean checkout of Hepta commit
`565ee9bb13c06e6aaf748611747617379b76c4c2`, tree
`27d0f2f15b4901c8934cab3e205350e3194e6716`. The original
`tools/bootstrap_hia_kernel.py` completed three native generations and two
empty-`PATH` self-rebuilds. Every artifact matched
`compatibility/hia-kernel-toolchain-lock.json`:

| Artifact family | SHA-256 |
| --- | --- |
| `candidate.hepta` | `9f4133795f113033bd5fd2ad7ed331989c2aafb7be7ff7fefb0ec53850e3baa6` |
| `B1.image.bin`, `B2.image.bin`, `B3.image.bin` | `f680b3d9c23d9559f1a43d36d1674dab24a4f0ec410572a61530eca2627b664f` |
| `compiler`, `compiler-rebuilt-1`, `compiler-rebuilt-2` | `b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78` |

`build_x86_owner_current_frame_v1.py` first revalidates the admitted input,
its two inverse maps, all seven compiler artifacts, the qualification report,
the original source and the existing caller link contract. It invokes the native
compiler twice with an environment containing only `PATH=""`, compares the full
objects, and applies only the caller contract's symbol aliases.

The builder then independently parses both ELF64 objects. It binds all 12 exports
and their wrapper geometries, compares the entire code section, and rejects
undefined symbols, relocations and additional allocated state. The 28 declared
alias names include internal functions; the actual public export count is 12.
The four caller-facing names are:

| HIA function | Caller symbol |
| --- | --- |
| `f19` | `hia_owner_lease_initialize` |
| `f21` | `hia_owner_lease_step` |
| `f26` | `hia_owner_lease_select_mutate` |
| `f27` | `hia_owner_current_frame` |

The whole aliased object is 95,616 bytes with SHA-256
`605b390c472448427269ddbadef2db9af6b5eb355357ce02a04cca3816dbc19a`.
Its `.text` section is 94,510 bytes with SHA-256
`86bb7d4657497b01b530469d387a3f9a34c4721ed7c2cecc1055149e60b78a0f`.

## Reproduction

From a HeptaKernel checkout, first reproduce or select the already qualified
compiler directory. A fresh bootstrap uses the original pinned Hepta checkout:

```sh
python3 -I -S -B tools/bootstrap_hia_kernel.py \
  --root /absolute/path/to/pinned/Hepta \
  --output /absolute/path/to/new/kernel-compiler
```

The explicit makefile provides separate input, build and readback operations.
Build commands require new output directories and retain previous evidence.

```sh
make -f tools/x86_owner_current_frame_v1_native.mk check-owner-current-frame-admission
make -f tools/x86_owner_current_frame_v1_native.mk admit-owner-current-frame
make -f tools/x86_owner_current_frame_v1_native.mk native-owner-current-frame \
  OWNER_FRAME_COMPILER_DIR=/absolute/path/to/qualified/kernel-compiler
make -f tools/x86_owner_current_frame_v1_native.mk verify-owner-current-frame-input
make -f tools/x86_owner_current_frame_v1_native.mk verify-owner-current-frame-native
```

The saved native verifier rereads the complete admission and compiler graph,
both recorded object outputs, command records, stderr, alias operation, source
identities and the final object. Readback does not rerun the compiler or execute
owner code.

## Retained evidence

`validation/owner-current-frame-20261226/` contains the actual bootstrap and
compiler qualification reports, input admission, empty-line inverse, native
build report and the 14-test admission run. All 14 tests passed with no skips.
The native build reports two compiler executions and zero owner-code or guest
executions. Independent saved readback also completed successfully.

`owner-component-evidence.tar.xz` preserves the input stages and full inverse
map, both compiler object outputs, the final object, complete fresh compiler
qualification directory, and bound repository inputs. `component-archive.json`
records its inventory and hash. Every archived member and its original source
was reread and compared. Receipt paths are preserved exactly; the archive is
an evidence bundle, and a standalone replay after arbitrary relocation requires
the recorded dependency paths or a new build from the pinned sources.

The actual original-source error-38 and alpha-only error-45 observations remain
retained in the operator diagnostic directories. Neither failed observation is
relabelled as a successful build. Stack capacity, the 438 frozen frame cases,
the linked IRQ caller, EOI, IRET and later IRQ recapture are separate execution
gates; component compilation alone supplies no credit for them.
