# Legacy runtime102 production HIA kernel entry

The explicit `production-kernel` target selects this legacy 102-object entry. Bare `make` selects the [runtime104 entry](production-kernel-entry-v2.md). This entry restores thirteen admitted compiler profiles, builds the original 101-object production runtime, qualifies and replays the HIA anonymous configuration component, and composes the 102-object kernel. A successful report binds the actual ELF64 and ELF32 images to their complete source and qualification inputs.

The original explicit `disk-init-runtime` target and its makefile remain available. The new entry retains the original baseline report and every original object identity.

## Build and verify

Choose a fresh output directory outside the checkout:

```sh
LC_ALL=C LANG=C make production-kernel PYTHON=/usr/bin/python3 HIA_PRODUCTION_OUTPUT=/absolute/heptakernel-production
```

Use the system Python with Linux sealed-memfd support and retain the C locale for GNU diagnostic parsers. The entry uses the capsules committed in the repository. See [portable toolchain restoration](production-runtime-toolchain-restoration-v1.md) for the thirteen profiles and their historical admission boundaries.

| Recorded stage | Result |
| --- | --- |
| Restore toolchains | Four pinned capsules; thirteen original admissions and twenty-six original builder arguments. |
| Build runtime101 | The unchanged production builder generates and verifies all 101 objects and its baseline image. |
| Qualify configuration | The frozen native component test executes the subject and incorrect variants with complete state observations. |
| Replay configuration | The independent semantic reader checks saved native observations and return values. |
| Compose runtime102 | The versioned builder adds the configuration object and derived bootstrap, then checks both images, metadata, caller binding, and four stack proofs. |

The entry verifies the complete composition again before publishing `status=BUILT`. Native compilation and component execution belong to their recorded stages; the composition builder itself performs zero HIA compilations and zero guest executions.

The final kernel identities are under `kernel.linked` and `kernel.image` in `report.json`. The composition report is under `composition_report`. Use these bound paths, including when inputs were adopted.

Repeating the build command against a completed output verifies it. The entry binds its Makefile and driver source identities, so a later change to those inputs invalidates that saved entry report. Retain the original evidence; use a fresh output or explicitly adopt the still-valid composition under the current entry sources. An incomplete or failed directory is retained and requires a fresh destination for a new attempt. Explicit cache verification is:

```sh
LC_ALL=C LANG=C make verify-production-kernel PYTHON=/usr/bin/python3 \
  HIA_PRODUCTION_OUTPUT=/absolute/heptakernel-production
```

To reuse already restored compilers, add `HIA_PRODUCTION_TOOLCHAIN_REPORT=/absolute/restored/report.json` to a fresh build. The entry runs the complete restoration verifier and uses its returned mapping. Four later stages still execute.

To adopt a completed 102-object composition, instead add `HIA_PRODUCTION_ADOPT_BUILD_REPORT=/absolute/composed/report.json`. Adoption verifies that report and records `mode=adopted`, zero stage commands, and its actual external identity. It does not claim a new restoration or compilation. These two reuse options are mutually exclusive.

## Temporary files, processes, and provenance

The entry owns `OUTPUT/temporary`, a directory belonging to the current user with mode 0700. It selects that directory through an explicit child `TMPDIR` and a scoped Python temporary-directory setting for parent verification. Prior process settings are restored afterwards. Only the selected temporary variable is recorded; unrelated environment values are not copied.

Compiler assembly intermediates and semantic-reader outputs therefore use task storage, including when the shared `/tmp` is full. The entry does not change global system directories.

The runtime102 composition process has a recorded 7,200-second outer deadline so its complete recursive verification can finish on slower hosts. Native component deadlines and all semantic, image and stack gates remain unchanged.

Every stage starts in its own process group. The entry waits without reaping the leader, then terminates and reaps the owned group. It preserves stdout, stderr, exact arguments, working directory, timeout, duration, exit status, selected temporary directory, and cleanup result on success, timeout, interruption, and failure.

Process controls exercise a leader exiting while its child ignores TERM, a timed-out stage, and exit code 7 with partial output. They inspect the actual child's process identity and stopped state. A process disappearing while its `/proc` record is read is treated as gone. The controls also create actual temporary files and check restoration of the parent's previous settings.

Pipeline verification requires exact scripts, argument arrays, timeouts, working directory, log roles, and temporary-directory provenance. Optional controls mutate the successful pipeline's saved invocations and require rejection.

## Execute and replay guests

A build does not execute guests. Restore the qualified QEMU runtime using [its pinned restoration entry](hia-qualified-qemu-runtime-restoration-v1.md):

```sh
python3 -I -S -B tools/restore_hia_qualified_qemu_v1.py \
  --output /absolute/qualified-qemu
```

Use its report's wrapper as `QEMU` and its separately identified executable as `QEMU_BINARY`. The wrapper supplies the captured loader and runtime; the binary identity is checked against the original qualification.

After building the production entry:

```sh
LC_ALL=C LANG=C TMPDIR=/absolute/heptakernel-production/temporary \
make test-production-kernel PYTHON=/usr/bin/python3 \
  HIA_PRODUCTION_OUTPUT=/absolute/heptakernel-production \
  QEMU=/absolute/qualified-qemu/runtime/run-qemu \
  QEMU_BINARY=/absolute/qualified-qemu/runtime/usr/bin/qemu-system-x86_64
```

This verifies the entry, applies real-ELF binding controls, executes the complete suite, and aggregates saved observations. The matrix has 12 runtime, 4 anonymous-memory, 4 mprotect, and 4 usercopy cases. A smoke run cannot qualify it.

The original positive-case observers are retained. A dedicated zero-header observer covers refusal before HIA configuration runs. Strict JSON comparison preserves exact address keys and complete page-table arrays while handling the key representation change at serialization.

Aggregation reads actual execution and semantic data, requires all 24 distinct cases, and binds source and image identities. A status label cannot replace these checks. Execution, binding-control, and aggregate outputs must be fresh. Set `HIA_PRODUCTION_EXECUTION`, `HIA_PRODUCTION_CONTROLS`, and `HIA_PRODUCTION_AGGREGATE` to new paths for another campaign.

Replay existing execution without new guests:

```sh
LC_ALL=C LANG=C TMPDIR=/absolute/heptakernel-production/temporary \
make replay-production-kernel PYTHON=/usr/bin/python3 \
  HIA_PRODUCTION_OUTPUT=/absolute/heptakernel-production \
  HIA_PRODUCTION_EXECUTION=/absolute/saved-execution \
  HIA_PRODUCTION_AGGREGATE=/absolute/new-aggregate
```

## Production change and acceptance

The HIA configuration function owns the previously static 256-byte anonymous header. Its production caller supplies the exact mutable prefix, read-only phase, and read-only geometry. The final binding checks actual load bytes, pointer transport, permission separation, complete context initialization, native call, and refusal guard.

All 101 original native bodies retain their bytes and relative order. The additional object has its own complete metadata section. Final-image proofs retain the boot, fault, syscall-exit, and callback-completion stack limits. See [runtime composition](native-disk-init-anon-config-runtime-v1.md).

The build report records `runtime_qualified=false` and `full_linux_acceptance=HOLD`. Guest qualification has its own report. Whole-Linux syscall, device, filesystem, architecture, and system integration obligations remain governed by the repository's separate inventory and acceptance gates.

## GitHub Actions

The versioned [production entry workflow](../.github/workflows/hia-production-kernel-entry-v1.yml) runs on relevant pushes to main and pull requests. It explicitly selects `production-kernel`, then performs process and invocation controls, qualified QEMU restoration, and the complete production suite plus replay.

Its sparse checkout includes the source closure, four compiler capsules, the captured QEMU capsule, and the eight pinned Linux-reference files used by the original production builder. Actions are selected by fixed commits. The Debian container remains a tag; each run records its OS and actual Python identity.

The job packs every available regular evidence file with its mode, reads the archive back, and retains an independent member index. Archive transport success is separate from the build and guest step outcomes. Failed runs retain available evidence; a packing failure attempts an unpacked diagnostic upload. Reports preserve their original absolute paths.

The workflow's YAML, eight shell blocks, and two embedded Python blocks have separate syntax evidence. A hosted execution is established only by its actual Actions run and artifact; local syntax validation is not a hosted or container result.

## Retained execution evidence

The [complete entry delivery](../validation/production-kernel-entry-v1-20261228/README.md) preserves a fresh five-stage bare-`make` build, a subsequent cached bare-`make` verification, and the adoption performed after merging the independently added V7 Makefile include. The fresh and cached runs bind the earlier entry Makefile; adoption binds the final merged Makefile. Their original reports and source snapshots remain separate.

The complete fresh archive contains 26,533 regular files and 928,396,813 original bytes. Cache readback checks every file's size, mode and SHA-256 and finds no added or changed file. Three process fixtures and twenty changed pipeline invocations pass their refusal and cleanup checks. The final merged entry adopts the verified composition with zero stage commands.

The fresh and adopted ELF64 and ELF32 hashes exactly match the independently composed runtime102 v4 images used by the retained 24-case campaign. That campaign records 696 syscall entries and 696 returns, followed by independent saved aggregation. These 24 cases describe the anonymous-configuration production suite; they are separate from the retained 83-target fault-controls workflow and from whole-Linux acceptance.

The final workflow includes `docs/**` in both push and pull-request path filters because its actual source closure contains runtime documents and a pinned source patch. Its updated syntax result is local evidence; an Actions result requires the corresponding hosted run.
