# Default HIA GS/SYSCALL startup integration

The default fixed disk-init image delegates GS initialization and SYSCALL setup
sequencing to `native_disk_init_syscall_start`. The production builder selects
`arch/x86_64/disk_init_syscall_start_boot.S`, appends one closed kernel-profile
object to the existing 97-object prefix, and binds 98 objects in both ELF64 and
ELF32. The assembly call inventory decreases from 26 to 25.

## Ownership and transport

The new bootstrap is mechanically derived from the original
`arch/x86_64/disk_init_boot.S`. The author checks the original source identity
and exact replacement region; the original file remains the qualification
input for the previously published component.

The 35-byte argument block binds these five values:

| Argument | Bound runtime symbol |
| --- | --- |
| descriptor | `gs_descriptor` |
| callback | `syscall_callback` |
| stack | `syscall_top` |
| GDT | `gdt` |
| capture | `native_syscall_capture` |

One five-byte direct CALL enters the coordinator. The following nine-byte
guard tests the complete 64-bit return value before reaching timer startup.
User-context success is required immediately before the argument block.

The HIA coordinator owns provider ordering and setup arguments. Its complete
GS and setup provider bodies are retained. The added object has no external
provider import, no relocation and no added ordinary-graph admission. All
97 predecessor objects remain in their original order with their original
object digests.

## Predecessor custody and image binding

`tests/disk_init_syscall_start_runtime_build_support.py` records the original
97-object report by exact path, length and SHA-256. Verification rereads and
authenticates that report before invoking its original verifier. An embedded
replacement does not satisfy predecessor custody.

The complete added native text and export record are checked in each loaded
image. The original bootcall aggregate retains its three metadata blocks,
2,656 bytes, eight records, five external call sites and contributing object
indices 91, 92 and 93. Only the inventory count and input commitment change
when the final object is appended.

The existing ordinary graph sizes, compiler/profile allowlists, stack policy
and original provider bodies remain unchanged.

## Actual qualification

The fresh runtime build uses 12 previously qualified compiler profiles.
Every native object and native build report was rebuilt; the campaign does
not assert a fresh upstream compiler bootstrap. The build froze 511 runtime
source inputs and a separately identified launcher, then reread all 512
entries and all 12 compiler binaries.

| Selected binding or stack campaign | Actual rejected controls |
| --- | ---: |
| New GS/SYSCALL startup binding | 164 |
| Syscall-exit stack | 57 |
| Descriptor-start binding | 119 |
| Device-prepare binding | 18 |
| Import-prepare binding | 18 |
| Context-start binding | 44 |
| Boot stack | 48 |
| Total | 468 |

The new binding's 164 controls comprise 12 predecessor-custody controls,
116 transport controls and 36 native-text/metadata/export controls. They
include 124 changed image payloads: 98 transient transport files and
26 in-memory native payloads. Those changed images are inspected rather than
executed. The original object files and loaded images are reread afterwards.

The normal-media and read-only-media campaigns each execute all 12 cases
across PC and Q35, including two program variants, missing-file and invalid
ELF/layout cases, low RAM and module overlap. Both campaigns passed final
source/tool/runtime/disk rereads.

| Guest campaign | Boots | Actual syscalls | Completed returns | Successful programs |
| --- | ---: | ---: | ---: | ---: |
| Normal media | 12 | 308 | 308 | 4 |
| Read-only media | 12 | 308 | 308 | 4 |
| Total | 24 | 616 | 616 | 8 |

### Fixed stack bounds

All four production proofs passed with the original factor of three and
4,096-byte additional reserve.

| Stack | Maximum use | Required reservation | Configured bytes |
| --- | ---: | ---: | ---: |
| Boot | 20,320 | 65,056 | 65,536 |
| Fault | 3,984 | 16,048 | 16,384 |
| Syscall exit | 55,984 | 172,048 | 262,144 |
| Callback completion | 55,984 | 172,048 | 262,144 |

The initial recovery build stopped on an objdump spelling difference before
qualification. Commit `fba02a1034d27ef17ffe0278192a88a1589c9903` binds the
old and new default-segment spellings to four exact REP instruction encodings;
its 12 positive and 32 refusal checks are recorded separately. The successful
runtime was rebuilt from scratch after that change. The earlier failed
attempt receives no successful build or guest credit.

## Records and reproduction

The [qualification directory](../validation/native-disk-init-syscall-start-runtime-20261220/README.md)
contains the summary, source manifest and publication state of the full raw
artifacts. The build output includes 19,268 files and both complete native
images. Its archive was reopened and each member compared with the original
bytes. External qualified compiler toolchains and the pinned QEMU runtime
retain their separate identities and provisioning steps.

The build and test entry points remain:

- `tools/build_disk_init_runtime.py`
- `tests/test_disk_init_syscall_start_runtime_binding.py`
- `tests/test_disk_init_syscall_exit_stack.py`
- `tests/test_disk_init_runtime.py`, with and without `--readonly-media`

The three descriptor/device/import workflows now run the new binding check
against their current image while preserving their historical component
counts. An actual successful workflow run is a separately observed result.

## Remaining kernel work

This qualification covers the fixed one-BSP, single-process disk-init
runtime. Timer activation and callback-dispatch default integration,
loader-alias startup ownership, authenticated current-task accounting,
general scheduling/process/signal semantics, the complete 82-target matrix
and whole-Linux obligations remain tracked independently.
