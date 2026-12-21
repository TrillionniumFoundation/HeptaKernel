# Explicit current102 owned positional I/O

`tests/test_disk_init_getcwd_owned_current_pio_runtime.py` runs the original
four owned-page `pread64` / `pwrite64` cases on the explicit 102-object image.
It uses its own qualification schema and requires the complete current-image
and matching transport verifiers. The original program generator, independent
model, frame dumper, case runner and observation function remain unchanged.

## Actual image and provider boundary

The prerequisite check reads the real retained101 native report. The first
101 paths and hashes must equal its original ordered inventory; the preserved
VM layer must still contain 64 objects. It checks the old caller at slot 75
and the active appended caller at slot 101 with their complete userviews ABI
contracts.

Both callers must import the following three ordinary providers under contract
4, with two call sites each. Their ordinary providers use contract 1. The
provider set is found uniquely in the real retained inventory, rather than
assigned fixed object indices:

| Provider | View parameters | Result | Effects | Provider imports |
| --- | --- | ---: | ---: | --- |
| `vfs_pio_preflight` | `[6, 7]` | 1 | 10 | None |
| `vfs_exec_pio_syscalls` | `[6, 7, 7]` | 3 | 14 | None |
| `vfs_pread_stage` | `[6, 7, 7]` | 1 | 14 | `vfs_pio_preflight` |
| `vfs_pio_commit` | `[7, 7, 7]` | 1 | 14 | `vfs_pio_preflight`, `vfs_exec_pio_syscalls` |

The verifier reads and relocates the complete `.text` of both callers and all
four providers against both actual final ELF files. It checks every relocation,
each of the six direct caller sites, the three provider dependency sites, the
unique destination exports and equality between ELF64 and ELF32 bindings. The
complete current verifier also preserves its original 101-object admission
gate and the complete appended-object proof. No legacy runtime report is
created.

## Unchanged four-case campaign

The ordered cases are `pc-a`, `pc-b`, `q35-a`, `q35-b`. Variant `a` uses 64 MiB
RAM, a 1024-byte ext2 block size and no module. Variant `b` uses 32 MiB RAM, a
4096-byte ext2 block size and a 1024-byte loader module.

| Original plan | Calls per board | Positional calls | Owned positional calls | `pread64` | `pwrite64` |
| --- | ---: | ---: | ---: | ---: | ---: |
| `a` | 38 | 21 | 19 | 12 | 9 |
| `b` | 37 | 20 | 20 | 8 | 12 |
| Both boards | 150 | 82 | 78 | 40 | 42 |

These are required cohort sizes, not a claim that a new campaign has run. The
original oracle requires six full-page transfers in the complete cohort and
noncontiguous two-segment transfers. It checks explicit 64-bit offsets,
short transfers, zero-prefix refusals, per-call return registers, shared cursor
behavior through seek returns, final canonical file state, initial frames and
every independently predicted anonymous physical page. Its expectations derive
from disk inputs, request history and original loader records. They do not use
native allocation results or page-table bytes as expected values. This cohort
contains no `getcwd` calls.

Every actual QEMU argument must match the selected image, board, RAM, disk,
module and qualified wrapper. The QMP journal permits only the original
read-only observation/control vocabulary. Every memory dump is bound to its
request, successful response, complete file bytes and exact address/length.
Final dumps must follow the last stop, and no resume may follow that stop.
Both initial six frames and anonymous frames come from the unchanged predictor.
Loader modules use the production PMM parser's `(start, end)` tuples; saved
JSON lists are compared canonically while predictions are parsed afresh.

## Execution and saved verification

The additive Make fragment is
`tools/disk_init_getcwd_owned_current_pio.mk`. It has no dependency on the
default 101-object builder and uses explicit image and transport inputs:

```sh
make test-disk-init-getcwd-owned-current-pio \
  DISK_INIT_GETCWD_OWNED_CURRENT_IMAGE_REPORT=/evidence/current102/image/link-report.json \
  DISK_INIT_GETCWD_OWNED_CURRENT_TRANSPORT_REPORT=/evidence/current102-transport/report.json \
  DISK_INIT_GETCWD_OWNED_CURRENT_PIO_OUTPUT=/evidence/current102-pio \
  QEMU=/tools/qemu/runtime/run-qemu \
  QEMU_BINARY=/tools/qemu/runtime/usr/bin/qemu-system-x86_64
```

The equivalent CLI is:

```sh
python3 -I -S -B tests/test_disk_init_getcwd_owned_current_pio_runtime.py \
  --image-report /evidence/current102/image/link-report.json \
  --transport-report /evidence/current102-transport/report.json \
  --qemu /tools/qemu/runtime/run-qemu \
  --qemu-binary /tools/qemu/runtime/usr/bin/qemu-system-x86_64 \
  --output /evidence/current102-pio
```

The output directory must be new. Failures remain recorded, including a failed
original case report when available. A successful run records
`bounded_owned_pio_qualified=True` under
`heptakernel.disk-init-getcwd-owned-current-pio-qualification.v1`.

```sh
make verify-disk-init-getcwd-owned-current-pio \
  DISK_INIT_GETCWD_OWNED_CURRENT_PIO_REPORT=/evidence/current102-pio/report.json

python3 -I -S -B tests/test_disk_init_getcwd_owned_current_pio_runtime.py \
  --verify-only /evidence/current102-pio/report.json
```

Saved verification accepts no execution arguments. It rechecks the complete
image/transport prerequisites, actual ancestry, both caller/provider graphs,
original oracle identities, all source snapshots, tools and artifact inventory.
It replays the unchanged full observation oracle for each saved case in a
disposable directory and compares both expected-output files. It then rereads
the source/tool/artifact closure and the original report. Saved replay starts
no guest and invokes no compiler.

## Development verification and limits

```sh
python3 -I -S -B tests/test_disk_init_getcwd_owned_current_pio_runtime_support.py -v
```

The structural suite includes real original user-program construction and the
original independent Python model for both variants. That construction invokes
the host assembler/linker/disassembler for ordinary disk input ELFs. Synthetic
image/QMP fixtures test contract, ancestry, dump, launch, failure and saved-mode
rejection boundaries. The module-record fixture comes from the production PMM
parser and also checks JSON roundtrip. The suite performs no HIA compilation,
native kernel workload or guest execution, and grants no image qualification.

An additional local development readback used already verified archive bytes
for both actual caller objects, the four providers and both final ELF files.
The original ABI contracts and complete text/rel32 checks succeeded. Its local
path projection was only for the byte-check input; historical reports were not
modified and full image prerequisites were not rerun in that readback.

The consumer retains `runtime_qualified=False`,
`default_runtime_integrated=False`, and `full_linux_acceptance='HOLD'`.
General usercopy, supervisor fault recovery, scheduling/SMP, complete per-call
kernel-state observation and full Linux compatibility are outside this bounded
positional-I/O claim.
