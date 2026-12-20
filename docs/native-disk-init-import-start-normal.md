# Runtime101 normal guest campaign

`tests/test_disk_init_import_start_guest.py` is an explicit consumer of
`heptakernel.disk-init-import-start-runtime-build.v1`. Admission requires a
complete **BUILT** image with 101 native objects, 33 assembly call sites,
the original four whole-runtime stack proofs, both final ELF encodings and
the same-build 100-object physical-address comparison. It never changes the
old runtime verifier, old guest entry points, or their original assertions.

Before any QEMU boot, the runner executes all 56 original/current metadata
controls and all 576 import-start transport attempts. The latter retain 128
native coordinator entries, nine separately labelled C return controls and
the original independent saved replay. Changed metadata copies are parsed
only; every guest launch receives the single admitted runtime image.

## Fixed normal program inventory

| Cohort | PC | Q35 | Original independent observer |
| --- | ---: | ---: | --- |
| Positive disk boot, 1 KiB and 4 KiB ext2 | 2 | 2 | `test_disk_init_runtime.run_case` and the complete runtime observer |
| `exit(0)`, `exit(257)`, `exit_group(-1)` | 3 | 3 | `test_disk_init_process.observe` |
| PIT interrupts interleaved with syscalls, two stop/resume observations | 2 | 2 | `test_disk_init_timer.run_case`, including all eight saved-observation controls |
| **Total actual boots** | **7** | **7** | **14** |

The four observer modules are byte-pinned. The campaign calls their original
functions directly and retains the original report for each case. Runtime101
adds complete byte comparison of both the writable 107-byte import request
authority and its readonly source in stopped guest memory. Timer cases make
this comparison at both original observation boundaries: 18 observations,
214 request bytes each. Internal prepare/import calls are not traced by this
observer; their graph and transport are qualified separately.

The user programs are authored after the image, observer inputs and exact
qualified QEMU binary have been frozen. PC/Q35 use the existing pinned QEMU
10.0.13 identity, independent ext2 disk generation and readback, original
register/page/VFS/descriptor checks, and external QMP termination. All inputs,
tools and the runtime are reread after the campaign. A partial or failed run
retains its reports and cannot set `normal_guest_campaign_qualified=true`.

## Commands

The build target requires a new output directory. Its thirteen producer
arguments are the original twelve plus `HEPTA_COMPACT_COMPILER_DIR`.

```sh
make check-disk-init-import-start-guest-source
make disk-init-import-start-runtime \
  DISK_INIT_IMPORT_START_NATIVE_REPORT=/absolute/path/to/verified-native101/report.json \
  DISK_INIT_IMPORT_START_RUNTIME_OUTPUT=build/import-start-image
make test-disk-init-import-start-normal \
  DISK_INIT_IMPORT_START_RUNTIME_REPORT=build/import-start-image/report.json \
  DISK_INIT_IMPORT_START_NORMAL_OUTPUT=build/import-start-normal \
  QEMU=/absolute/path/to/qualified/qemu-wrapper \
  QEMU_BINARY=/absolute/path/to/qualified/qemu-system-x86_64
```

The first command checks the real retained source identities and the new
request observer, without claiming native or guest execution. Supplying a
native report uses the existing builder's original full verification and
claims no new native compilations. Omitting it requests a fresh build with
all compiler paths supplied through the existing Make variables.

The dedicated `native-disk-init-import-start-normal.yml` workflow rebuilds all
released producer profiles, builds the complete image, then runs this fixed
campaign. It retains source/environment identities and failure artifacts.
Its definition is executable; a workflow file alone is not execution evidence.

## Acceptance scope

Only a completed run can qualify the **normal runtime101 guest campaign**.
The original full runtime matrix and its refusal-path campaigns remain
separate. This entry does not close scheduling, wait/reaping/signals, general
process ownership, all syscall behavior, SMP or driver/platform coverage.
`runtime_qualified=false`, `full_runtime_matrix_qualified=false` and full Linux
acceptance **HOLD** remain in its report, even when the normal campaign passes.
