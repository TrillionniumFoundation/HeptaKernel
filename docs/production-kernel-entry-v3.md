# Runtime105 production build entry

The explicit `production-kernel-v3` target builds or adopts the 105-object HIA
initial-user-entry runtime. Its source is separate from production-v1/v2 and
the root Makefile. The entry records `BUILT`, `runtime_qualified=false`, zero
new guest executions and `full_linux_acceptance=HOLD`. Guest qualification and
installation retain separate receipts.

## Fresh chain

```sh
make -f tools/hia_production_boot_v3.mk production-kernel-v3 \
  HIA_PRODUCTION_V3_OUTPUT=/absolute/production-v3
```

`build-production-kernel-v3` is an alias for the same target. The Python defaults
to `/usr/bin/python3`; `HIA_PRODUCTION_V3_PYTHON` selects an interpreter when all
component and ancestor receipts use that same actual interpreter.

| Stage | Original producer or verifier |
| --- | --- |
| Build baseline104 | The complete unmodified production-v2 entry, including its runtime101–104 producers and saved checks. |
| User-entry component | The original native campaign, including 742 ordinary/retained observations, 26 protected refusals and eight incorrect compiled variants. |
| Saved replay | The original component `--verify-only` reader, with zero new native subject executions. |
| Saved controls | The nine original omitted, duplicated and changed-evidence rejection controls. |
| Compose runtime105 | The original runtime105 composer, which recursively verifies the runtime104 baseline and native component, binds both final images and retains all four original stack proofs. |

An existing original thirteen-profile restoration can be selected with
`HIA_PRODUCTION_V3_TOOLCHAIN_REPORT=/absolute/restored/report.json`. The path
is passed unchanged to production-v2; the component compiler paths are taken
from that verified restoration. With no supplied path, production-v2 restores
its pinned capsules and the v3 component uses that restoration. No pre-existing
machine-specific native report is required.

The outer production-v2 stage has a 28,800-second deadline. The original runtime105
composition and recursive readback each have 7,200 seconds. These orchestration
limits do not alter original guest watchdogs, native checks or stack limits.
Each stage retains its exact script identity, argument list, locale, private
temporary directory, process-group cleanup result and complete stdout/stderr.
A failed directory remains intact; retry in a fresh output directory.

## Adopt a completed runtime105 composition

```sh
make -f tools/hia_production_boot_v3.mk production-kernel-v3 \
  HIA_PRODUCTION_V3_OUTPUT=/absolute/current-entry \
  HIA_PRODUCTION_V3_ADOPT_BUILD_REPORT=/absolute/runtime105/report.json
```

Adoption snapshots the original composition and both image identities, runs
`tools/build_disk_init_user_entry_runtime_v1.py --verify-only` in an isolated
process, and requires the exact same selection afterwards. It freezes the
current root Makefile, v3 entry and runner sources in the new receipt. A changed
report, image or entry source prevents success. Runtime102/104 reports cannot
be relabeled as runtime105, and an original build cannot be presented as guest-qualified.

The original runtime105 verifier follows runtime104/103/102/101 compositions and component
reports. It does not replay the old production entry receipts that froze an
earlier Makefile. Adoption therefore permits a new entry binding after a
default Makefile change when the original composition's own inputs remain
unchanged. All original reports and image bytes remain untouched. Reusing an
old v3 receipt after changing the Makefile is rejected; create a fresh adoption
instead. This mechanism does not authorize a default change by itself.

## Recheck the selected build

```sh
make -f tools/hia_production_boot_v3.mk verify-production-kernel-v3 \
  HIA_PRODUCTION_V3_OUTPUT=/absolute/current-entry
```

Repeating `production-kernel-v3` also checks the existing receipt and runs the
original runtime105 verifier again. Each readback is retained under `OUTPUT/readbacks/`
without rewriting the entry report. The Python CLI additionally accepts
`--verify-only REPORT --verification-output FRESH` for a precise readback path.

## Full guest matrix and independent aggregation

```sh
make -f tools/hia_production_boot_v3.mk test-production-kernel-v3 \
  HIA_PRODUCTION_V3_OUTPUT=/absolute/current-entry \
  QEMU=/absolute/qualified-qemu/runtime/run-qemu \
  QEMU_BINARY=/absolute/qualified-qemu/runtime/usr/bin/qemu-system-x86_64
```

This checks the original runtime105 runner's source derivation, executes `--suite all`,
then invokes its saved semantic aggregator. The 24 cases remain 12 runtime,
four anonymous-memory, four mprotect and four usercopy workloads. The added
observer checks the actual 64-bit phase and entry count: 16 positive entries and
eight early refusals. Internal calls are not directly traced, and the
unexpected-return guest path remains unqualified.

Use fresh `HIA_PRODUCTION_V3_EXECUTION` and `HIA_PRODUCTION_V3_AGGREGATE` paths
when repeating a campaign. `execute-production-kernel-v3` and
`replay-production-kernel-v3` expose those stages separately.

`test-production-kernel-v3-driver` uses small isolated metadata fixtures. It
checks changed images, composition replacement, changed Makefile and entry
sources, original-verifier failure retention, fresh stage order, and real Make
invocation of the new CLI. Its command fixtures never compile or execute HIA
or boot a guest; they qualify the entry orchestration only.
