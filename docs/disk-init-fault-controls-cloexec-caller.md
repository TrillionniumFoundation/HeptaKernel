# Runtime102 ioctl/cloexec caller

This adapter covers the existing `test-disk-init-ioctl-cloexec-caller` workflow
target. It selects the complete fault-controls runtime102 and runs the unchanged
`tests/test_disk_init_ioctl_cloexec_frame.py` once in a fresh Python process,
through the original `run_disk_init_runtime_consumer.py --profile frozen-open`.
The original source, assertions, provider verification and live complete guarded
root comparisons remain the executable oracle.

The candidate's ELF64 and ELF32 complete native graph is verified before and
after the original main. Three original component reports select three complete
objects already present in that graph:

| Original argument | Original baseline role | Object shape |
| --- | --- | --- |
| `--native-report` | `usercopy_frame_report` | One `native` object |
| `--owner-report` | `usercopy_providers.cloexec_report` | One `native` object |
| `--fionread-report` | `usercopy_providers.fionread_report` | One `native` object |

Each object is bound with the existing native adapter's single-object selector.
An original path and a coordinator's copied path may differ; the relation must
be unique and every complete object byte must agree. The source report role is
retained separately from this shared schema selector. No original builder,
observer, verifier, native15 registry or runtime profile is changed.

## Independent Linux input

`--linux-reference-report` is mandatory and remains an independent input in the
original wrapper's `argument_binding`; it is never a runtime component. The
existing vector adapter's `read_reference` verifies the original host, PC and
Q35 raw artifacts, tools, inputs and source snapshots: 222 fixtures and 246
calls per environment, or 738 retained raw observations. This is readback of
existing Linux executions. The adapter launches no new Linux or HeptaKernel
guest.

The original caller excludes reference fixture setups outside its resident
status-flag contract. It retains 162 fixtures and 162 calls, and records the
60 omitted fixtures with the original reason. Numeric host descriptor values
are rebased to resident descriptor slots; this host caller does not exercise
guest virtual address rights.

## Closed original execution inventory

| Original generator | Cases | Caller calls |
| --- | ---: | ---: |
| `cases()` | 334 | 546 |
| `reference_cases(reference)` | 162 | 162 |
| `controlled_cases()` | 26 | 26 |
| Total | 522 | 734 |

Of the 734 caller calls, 668 enter real owners, 26 use import controls and 40
are original shape, frame or stopped-process refusals. The original live test
compares all 160 frame bytes, 4,096 user bytes and 122,880 context bytes on
every call, including refusal cases. Guard comparison remains the original
live check. The real-owner and controlled libraries preserve their separate
qualification scopes.

The original main uses exactly two C compiler commands and two linker commands.
It performs no new HIA compilation. The adapter checks those four exact argv
lists and their terminal logs, both exact C double sources, both linked caller
text/privilege-metadata bindings, and the real library's two complete provider
text bindings. Saved verification never loads a subject library.

## Saved verification scope

The original caller has no `verify_saved` function. This adapter records its
scope explicitly as **artifact/full-case-catalog/full-blob readback** and keeps
`full_semantic_replay_added_by_adapter=false`.

The reader checks the exact ordered 522-case catalog and all 734 command steps,
full-width values, execution-class fields, root extents, scalar records against
their saved raw roots, and per-case root continuity. Every compressed root blob
is fully decompressed and checked; unused or missing blobs fail verification.
Every original counter is recomputed from the complete trace. All original
source records require matching reviewed bytes, a full output snapshot, and
membership in the adapter's inventory frozen before execution. The original
wrapper receipt, final report, exact terminal JSON records, and complete file
census are checked as separate artifacts.

This does not add a second whole-root semantic oracle. Guard bytes were not
persisted by the old caller, so saved guard-byte replay credit is zero. Native
execution credit comes from the original main and its live assertions. Saved
readback itself reports zero new native calls, compiler executions, Linux
executions and guest executions.

## Commands

Use a fresh output directory; no failed run is automatically retried:

```sh
python3 -I -S -B tests/test_host_disk_init_fault_controls_cloexec.py \
  --runtime-report /absolute/runtime102/report.json \
  --linux-reference-report /absolute/linux-owned-cloexec-reference/report.json \
  --output /absolute/new-runtime102-cloexec-caller

python3 -I -S -B tests/test_host_disk_init_fault_controls_cloexec.py \
  --verify-report /absolute/new-runtime102-cloexec-caller/report.json

make -f tools/disk_init_fault_controls_cloexec.mk \
  test-disk-init-fault-controls-cloexec-unit
```

The retained reference used by the existing campaign is
`/home/qq/heptakernel-hia-native-20261225-baseline83-r1/reference/linux-owned-cloexec-reference/report.json`;
it must still be supplied explicitly. This document does not assert that the
new caller campaign has executed. Actual results belong in its produced
report and published campaign evidence. Completion of this one original
target does not promote the default runtime or the full 83-target matrix;
full Linux acceptance remains `HOLD`.

The 15 unit controls use synthetic catalog data and independent tiny assembled
ELF fixtures. They reject changed recipes, objects, linked text/metadata, C
sources, commands, cases, blobs, counters, snapshots, logs and qualification
scope. Those fixtures are never executed as HIA or Linux evidence.
