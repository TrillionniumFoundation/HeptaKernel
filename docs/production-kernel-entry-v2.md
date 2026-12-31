# Default runtime104 production build entry

The versioned `production-kernel-v2` entry constructs the 104-object HIA kernel
with native anonymous-header initialization, cold paging configuration and
memory-success publication. It preserves the original component producers,
saved semantic readers, composition builders, image bindings and stack limits.
Every original producer runs in a separate process under `LC_ALL=C` and `LANG=C`.

The root `all` target selects `production-kernel-v2`, so bare `make` uses this
entry. It also remains available explicitly through `tools/hia_production_boot_v2.mk`.
The legacy `make production-kernel` target continues to select runtime102.
Default adoption requires the complete runtime104 guest campaign, independent
saved aggregation, and exact image continuity through a fresh current-entry
receipt. Original reports keep their original selection and qualification fields.

## Fresh build

Use the system Python with Linux sealed-memfd support and a fresh output outside
the source checkout:

```sh
make \
  HIA_PRODUCTION_V2_OUTPUT=/absolute/production-v2
```

`HIA_PRODUCTION_V2_PYTHON` defaults to `/usr/bin/python3`. The entry and all
adopted component reports must use the same actual interpreter identity.

| Stage | Actual work |
| --- | --- |
| Original production-v1 build | Restore thirteen pinned compiler profiles, construct runtime101, qualify and replay anonymous configuration, and compose runtime102. |
| Baseline and toolchain checks | Run the original entry and restoration verifiers. |
| Paging component | Execute its native campaign and original saved reader. |
| Runtime103 | Compose the complete original102 image with the cold paging owner. |
| Memory component | Execute its native campaign against the exact original five-object memory-admit provider and replay it. |
| Runtime104 | Compose the original103 image with the memory-success owner, then verify all source, object, native-text, image and stack bindings. |

An existing thirteen-profile restoration can be reused by adding
`HIA_PRODUCTION_V2_TOOLCHAIN_REPORT=/absolute/restored/report.json`. This skips
only the original restoration; all subsequent build and native gates remain.
The default build path needs no previously generated report at a machine-specific
path. It uses the repository's pinned compiler capsules and original source.

The fresh runtime102 ancestor entry receives a 14,400-second outer deadline;
individual deep composition and recursive verification processes receive 7,200
seconds. These limits govern the external orchestration. Original per-guest
watchdogs, component checks and stack policies remain unchanged.

Every command retains its exact argument array, script identity, selected
temporary directory, locale, timeout, exit status, process-group cleanup and
complete stdout/stderr. A failure retains the incomplete output; retry with a
fresh directory. Original producers keep their own complete observations.

## Adopt a completed composition

An already composed runtime104 can be adopted through the original recursive
runtime104 verifier:

```sh
make \
  HIA_PRODUCTION_V2_OUTPUT=/absolute/current-entry \
  HIA_PRODUCTION_V2_ADOPT_BUILD_REPORT=/absolute/composition/runtime104/report.json
```

Adoption freezes the selected composition identity before executing the original
`--verify-only` CLI in an isolated process and rejects a changed identity after
the verifier returns. It checks the complete ancestor images, original component replays, actual linked
bytes and all original stack proofs. The new entry then binds both final image
identities, the composition identity, its own sources and the current root
Makefile. Adoption creates no HIA compilation or guest execution. A report for
runtime102 or runtime103 cannot be relabeled as runtime104.

The entry reports `BUILT`, 104 native objects, `runtime_qualified=false`, and
`full_linux_acceptance=HOLD`. Guest qualification and installation have separate
records. These fields preserve the distinction between constructing an image,
executing its complete test matrix, and installing a kernel.

## Cached verification

Repeating a completed build first checks the exact saved source and image
identities and then runs the full original runtime104 verifier again. Each
readback is retained under `OUTPUT/readbacks/` without rewriting the build
report. Explicit verification is:

```sh
make -f tools/hia_production_boot_v2.mk verify-production-kernel-v2 \
  HIA_PRODUCTION_V2_OUTPUT=/absolute/current-entry
```

The Python CLI also accepts `--verify-only REPORT --verification-output FRESH`
to select a precise readback directory. Changes to the entry, root Makefile,
build scripts or selected image invalidate the old entry binding. Preserve that
receipt and create a fresh adoption of a still-valid original composition.

## Complete guest campaign

Restore the pinned emulator with `tools/restore_hia_qualified_qemu_v1.py`, then
provide both the wrapper and the actual emulator binary:

```sh
make -f tools/hia_production_boot_v2.mk test-production-kernel-v2 \
  HIA_PRODUCTION_V2_OUTPUT=/absolute/current-entry \
  QEMU=/absolute/qualified-qemu/runtime/run-qemu \
  QEMU_BINARY=/absolute/qualified-qemu/runtime/usr/bin/qemu-system-x86_64
```

This applies the original image-binding and saved-data controls, executes
`--suite all`, and runs the original semantic aggregator. The full matrix is
12 runtime, four anonymous-memory, four mprotect and four usercopy cases.
Use fresh `HIA_PRODUCTION_V2_EXECUTION`, `HIA_PRODUCTION_V2_AGGREGATE`,
`HIA_PRODUCTION_V2_BINDINGS` and `HIA_PRODUCTION_V2_DATA` paths when repeating a
campaign. `replay-production-kernel-v2` rechecks existing guest observations.

The thirteen separate driver tests use small metadata fixtures and Make dry runs. They
check exact adoption, replacement during verification, changed sources/images, altered commands, failure
retention, build-stage order, bare-default and explicit-legacy routing, and the complete guest target. They perform no
HIA compilation, original component execution or guest qualification.

## Retained qualification and default-entry continuity

The [runtime104 delivery](../validation/native-disk-init-memory-commit-runtime-v1-20261230/qualified-full24-with-pipeline-replay-r1/README.md)
preserves the runtime103 ancestor and runtime104 successor: 24 observed PC/Q35
boots and 696 syscall entries and returns per image. The original pipeline's
48 boots and its saved semantic verification remain immutable. Runtime104
retains the 65,536-byte boot stack and its original maximum requirement of
64,912 bytes.

A default-entry adoption runs the original runtime104 `--verify-only` CLI once
in a fresh output and binds the same linked and boot-image bytes. This is a new
entry receipt with zero new guest executions; it does not turn historical
`default_runtime_installed=false` fields into different observations. Whole-Linux
acceptance remains HOLD. The runtime104 Actions workflow builds through bare
`make`; the runtime102 workflow keeps its explicit legacy target. Each retains
its separate full guest campaign and saved aggregation for future requested CI
runs, whose success must be established by their own actual receipts.
