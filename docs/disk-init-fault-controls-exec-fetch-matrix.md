# Runtime102 init-file refusal consumer adapter

The fault-controls candidate has an additive entry point for
`test-disk-init-exec-fetch-runtime`. It runs the original five init-file refusal
conditions on PC and Q35 against the same unchanged 102-object image. The
original fixture mutation and complete runtime observer bodies are reused.
This campaign changes disposable disk fixtures after the kernel is frozen.

## Closed ten-boot campaign

| Condition | Ext2 block size | Final phase | Full-width native status | Stat calls per boot | Read calls per boot |
| --- | ---: | ---: | ---: | ---: | ---: |
| `missing-init` | 1 KiB | 5 | -2 | 1 | 0 |
| `directory-init` | 1 KiB | 6 | -21 | 1 | 1 |
| `oversize-init` | 4 KiB | 5 | -27 | 1 | 0 |
| `empty-init` | 1 KiB | 7 | 1 | 1 | 1 |
| `bad-read-block` | 4 KiB | 6 | -5 | 1 | 1 |

Each row runs on both PC and Q35 with 64 MiB RAM, one CPU, no module, readonly
media and the original 180-second timeout. The ten-boot requirements are
ten stat calls, six read calls, zero user syscalls and zero completed user
returns. The call counts come from the complete original native acquisition
work and static bindings; the adapter does not claim direct tracing of each
internal native call instruction.

The target and its exact recipe are read from the current
`.github/workflows/native-ext2-vfs-syscall.yml` and `tools/disk_init_runtime.mk`.
The current inventory contains 83 targets. These ten boots cover one target.
They cannot inherit prior guest credit from the original101 image or other
runtime102 campaigns.

## Runtime and observer selection

The existing candidate-aware selector runs the retained runtime102 verifier,
including its original native-object and stack checks. The original101 report
is verified separately through its own verifier. The additional exec-fetch
observer module is loaded at its retained baseline pathname, and its bytes
must match the reviewed implementation. Its baseline module, support module
and exact five-kind catalog must retain their original roles.

The old consumer main contains its loop inline. The adapter executes the same
original user-program constructor, disk constructor, `mutate_fixture`, live
runner and complete `support.observe` functions, with an explicit candidate
report selection. No original verifier function, observer global or historical
report is rewritten. All ten cases use the original candidate's exact image
receipt. No boot assembly or HIA compilation occurs in the campaign.

## Original and final fixture roles

Every case creates a fresh ordinary `a` user program and disk after the frozen
candidate and sources. Before mutation, the adapter retains the original
program record and exact `disk/runtime-fixture.json` receipt. The ordinary
stimulus binder checks that actual original ELF, source/object/linked receipts
and complete syscall table in their original role. This original program is
never credited as having run in the refusal cases.

The unchanged original mutator then creates the selected final condition.
The missing case removes `/bin/init`; the directory case replaces it with a
directory; the oversize and empty cases replace it with exactly 65,537 and
zero bytes. The bad-read case changes the first data block to
`image_bytes / block_size + 7`. The final fixture has its own authoritative
`exec-fetch-fixture.json`. Earlier fixture manifests retain their original
pre-mutation disk hashes.

The adapter reconstructs exactly the permitted field changes from that
preserved original manifest. The oversize/empty program records retain the
original mutator's explicit `controlled_non_elf_init_payload` role; they are
not presented as the original loaded ELF. Newly authored replacement bytes
must equal their independent debugfs dump. Every original mutation command,
argument, successful exit status and complete stdout/stderr capture is bound
to the final case. This includes the intentional absence of fsck after the
out-of-range data-block edit.

A separate bounded reader examines the final disk bytes directly. It checks
the ext2 geometry, both directory levels, inode group/table extents and the
actual `/bin/init` entry. It compares the complete six-word stat metadata with
the recorded independent debugfs result, including full 64-bit regular-file
size. It independently confirms the selected absence, directory type,
oversize/empty length or exact invalid first block. This reader handles the
small direct-block directories authored by these fixtures; it does not claim
general ext2 support. No HIA parser output is used as its expected disk state.

## Complete observations and readback

The original observer checks the whole 256-byte runtime diagnostic prefix,
256-byte private acquisition work, 48-byte stat reply and 65,576-byte ELF
envelope for each case. It also checks the imported VFS state, unchanged
process roots, unentered user context, untouched page/stack publication roots,
initial PMM ownership, all six claimed frames, retained loader aliases,
disabled timer, native stop state and the complete CPU control/selector/stack
state at the fail-stop boundary.

Every immutable runtime load byte remains compared with the same candidate
image. Each device context, final DMA state, readonly snapshot and complete
4,194,304-byte backing disk is checked. Across ten machines the observer
compares 2,560 private work bytes, 480 stat bytes, 655,760 ELF-envelope bytes
and 41,943,040 readonly disk bytes. No initial user page is released by this
campaign.

The adapter binds the exact QEMU command, board/RAM/media configuration,
launch receipt, 180-second timeout, stopped snapshots, all physical dump
receipts and CPU/PIC observations. The strict existing QMP reader accounts
for the complete journal. The exact debug bytes must identify the selected
phase and unsigned representation of the full-width status. Original program
creation, disk creation, final fixture freeze and machine launch must occur
in that order after the candidate freeze.

Saved replay repeats the complete original observer in temporary directories
and compares both `observations.json` and `expected-calls.json` byte-for-byte.
It rereads the original/final manifests, final disk metadata, exact mutation
journal, source snapshots, eleven tools, both runtime report roles and all
artifact identities. It neither reruns filesystem tools nor modifies original
artifacts. Replay adds zero guest, assembler, HIA compiler or privileged host
executions.

## Commands

Run the local controls:

```sh
make -f tools/disk_init_fault_controls_exec_fetch.mk \
  test-disk-init-fault-controls-exec-fetch-unit
```

The filesystem integration control uses the original mutator for all five
kinds and compares the actual generated disks with the independent reader.
It requires GNU binutils and `mke2fs`, `debugfs`, `e2fsck`. Tool discovery uses
the original fixture's `MKE2FS`, `DEBUGFS` and `E2FSCK` overrides, so an isolated
e2fsprogs capsule can supply the tools. To run that control alone:

```sh
python3 -I -S -B tests/test_disk_init_fault_controls_exec_fetch.py \
  OriginalFilesystemControls
```

Run all ten new cases in a fresh process and output directory:

```sh
python3 -I -S -B tests/test_guest_disk_init_fault_controls_exec_fetch.py \
  --runtime-report /absolute/runtime102/report.json \
  --qemu /absolute/qualified-qemu/run-qemu \
  --qemu-binary /absolute/qualified-qemu/usr/bin/qemu-system-x86_64 \
  --output /absolute/new-runtime102-exec-fetch10
```

Replay the result:

```sh
python3 -I -S -B tests/test_guest_disk_init_fault_controls_exec_fetch.py \
  --verify-report /absolute/new-runtime102-exec-fetch10/report.json
```

The make equivalents are `test-disk-init-fault-controls-exec-fetch` and
`verify-disk-init-fault-controls-exec-fetch`, using
`FAULT_EXEC_FETCH_RUNTIME_REPORT`, `FAULT_EXEC_FETCH_QEMU`,
`FAULT_EXEC_FETCH_QEMU_BINARY` and `FAULT_EXEC_FETCH_OUTPUT`. The CLI accepts
no subset or smoke mode and refuses abbreviated role arguments. The QEMU
executable must have the pinned 10.0.13 identity.

## Validation and remaining gates

All nine controls pass. They cover all five disk conditions in both block
geometries, inode-group crossing, full-width file size, directory type,
incorrect metadata, exact bad-block selection, malformed superblocks and
directory records, image boundaries, current target/recipe inventory,
original case counts, refusal phases, unsupported user-entry/reclamation
claims and incorrect compilation/execution accounting.

The ninth control passed with the separately retained e2fsprogs capsule: it
assembled the original user program, constructed and modified all five real
disk fixtures, and checked their complete mutation command journals and final
directory/inode conditions. Its tool-availability guard was corrected to honor
the original environment overrides. This adds real filesystem-tool execution
and one user-program assembly, with zero HIA or guest execution credit.

A complete successful actual ten-boot campaign and saved replay are required
before `full_exec_fetch10_matrix_qualified` can be true. Reports keep
`runtime_qualified: false`, `full_runtime_consumer_matrix_qualified: false`,
`default_profile_changed: false`, `execve_qualified: false` and whole-Linux
acceptance `HOLD`. Other original consumers, process replacement, initial
frame release, general recovery, scheduling/SMP and default promotion remain
separate obligations.
