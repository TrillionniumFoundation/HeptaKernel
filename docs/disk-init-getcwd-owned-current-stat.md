# Current102 owned metadata and pathname consumers

The explicit stat consumer runs the unchanged original `stat`, `lstat` and
`newfstatat` workloads against a current102 image and its matching full transport
report. It uses the original program generator, four-case runner, frame dumper,
independent allocator, and complete-memory observer. The original runtime101
consumer and its historical inputs remain separate.

## Two profiles

| Profile | Original variants | Cases | Required syscall returns | Metadata calls |
| --- | --- | ---: | ---: | ---: |
| `metadata` | a, b | 4 PC/Q35 | 146 | 90 |
| `owned-paths` | c, d | 4 PC/Q35 | 122 | 70 |

Each profile retains the original 64/32 MiB memory sizes, 1024/4096-byte ext2
blocks, and the second variant's 1024-byte boot module. Profiles are explicit
and cannot be mixed in one result. The pathname profile requires its original
cross-page and physically noncontiguous captures, short captures, legacy output
cases and metadata copy failures. Neither workload contains getcwd syscall 79.

```sh
make test-disk-init-getcwd-owned-current-stat \
  DISK_INIT_GETCWD_OWNED_CURRENT_IMAGE_REPORT=/absolute/current/image-report.json \
  DISK_INIT_GETCWD_OWNED_CURRENT_TRANSPORT_REPORT=/absolute/current/transport-report.json \
  DISK_INIT_GETCWD_OWNED_CURRENT_STAT_PROFILE=metadata \
  DISK_INIT_GETCWD_OWNED_CURRENT_STAT_OUTPUT=/absolute/new-metadata-run \
  QEMU=/absolute/qualified/run-qemu \
  QEMU_BINARY=/absolute/qualified/usr/bin/qemu-system-x86_64
```

Select `DISK_INIT_GETCWD_OWNED_CURRENT_STAT_PROFILE=owned-paths` and a fresh output
directory for the pathname cohort. The default output directory includes the
profile name. Both report arguments and the qualified actual QEMU binary are
required; a selected legacy runtime report is not an accepted substitute.

## Image and observation binding

Before execution, the consumer invokes the complete current image and transport
verifiers. It then binds both the retained slot75 caller and the active slot101
caller to the original `native_vfs_open_packet` and `native_vfs_newfstatat`
providers. Both providers have no external imports. The consumer requires the
complete caller/provider text, caller rel32 operands, ordered 102-object
inventory, and ABI records in both ELF64 and ELF32 images. Original 101-object
ancestry must remain intact.

Every launch is bound to its actual wrapper, image, disk, board, memory, boot
module, QMP socket and command arguments. QMP request/response records must
account for all captured frames and independently predicted anonymous pages.
The complete input source closure and qualified tools are captured and reread.
The original program constructor encodes pathname length and slot number in the
high action bits. The consumer independently reconstructs those actions and the
entire deduplicated pathname table, and checks the actual binary syscall plan,
pathname input file, tool commands, outputs and resulting ELF receipt.

The report uses
`heptakernel.disk-init-getcwd-owned-current-stat-qualification.v1` and records the
selected profile. Failed prerequisites or guest attempts retain a `FAIL` report
and any original failed case output. An existing output directory is refused.
The consumer does not modify original observer globals or provide an invented
legacy runtime envelope.

## Saved replay

```sh
make verify-disk-init-getcwd-owned-current-stat \
  DISK_INIT_GETCWD_OWNED_CURRENT_STAT_REPORT=/absolute/completed-run/report.json
```

Replay revalidates the image, transport, complete inputs, tools, manifests,
launches, QMP observations and full original oracle. Its temporary oracle output
must exactly match the retained expected-call and expected-memory documents.
It runs no new guests or compiler. The saved profile cannot be overridden on the
command line, and a changed profile or mismatched qualification flag is refused.

## Local checks and scope

```sh
python3 -I -S -B tests/test_disk_init_getcwd_owned_current_stat_runtime_support.py
```

The 21-test suite checks original case equivalence, invalid profiles, both caller
bindings, leaf provider contracts, changed complete text/relocations, complete
transport preconditions, QMP journals and module geometry, changed source
snapshots, per-case counts, binary pathname/plan bytes, original tool arguments,
failure preservation and saved-mode refusal. It also uses the original generator
to assemble all four ordinary ELF inputs and runs the independent memory models
for all four variants. Synthetic image and execution specimens remain explicitly
labeled and carry no HIA or guest execution credit.

This source increment makes two original syscall cohorts available to the
explicit current102 image. Actual guest qualification still requires those
cohorts to run on the retained image and qualified QEMU inputs. The default
runtime and whole-Linux acceptance remain unchanged at `HOLD`.
