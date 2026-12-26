# Runtime102 ordinary, process and timer consumer adapter

## Actual qualification — 2026-12-26

The complete new runtime102 campaign passed on ai395 at adapter commit
`0bc404f4f731d8430cfdd26aa1343d582ad025bf`. Its one producer process completed
with exit code 0 after 355.253 seconds and an empty stderr. It executed all
34 required boots, 1,074 actual syscall entries and 1,068 returns. The six
terminal process exits correctly did not return. The complete saved replay
passed all 34 observations, including 720 observed PIT interrupts and 32 timer
observer controls, with zero added guest, compiler or native host executions.

The [execution evidence](../validation/runtime102-baseline34-20261226/execution-evidence.json)
records every case, exact runtime/source identities, launch command and original
small logs. The [authoritative process state](../validation/runtime102-baseline34-20261226/process-final-state.json)
confirms successful terminal publication. The [saved replay receipt](../validation/runtime102-baseline34-20261226/saved-replay.json)
retains the separate candidate and baseline verification roles.

The 26,604,330-byte original report has SHA-256
`b906438d28e2e69717daa8703bc6e1b5be33d5839b373d0ba60d1ef2ade25a4e`.
Its complete 6,187-file artifact inventory remains at the recorded ai395 path.
The committed compact evidence is not a replacement for those raw files.
`full_baseline34_matrix_qualified` is now true for this exact image and run;
the complete 83-target consumer matrix, default promotion and whole-Linux
acceptance retain their separate open gates.

## Adapter design

The HIA fault-controls candidate has an explicit entry point for the existing
disk-init baseline34 matrix. It runs the original ordinary disk, process and
timer bodies against the actual 102-object image. The candidate build report
and its original 101-object baseline remain distinct inputs, with their
existing verifiers and source identities intact.

## Consumer scope

| Campaign | Cases | Full-run requirement |
| --- | ---: | --- |
| Writable ordinary disk-init | 12 | PC/Q35 positive workloads, missing-file and malformed-ELF refusals, low RAM and module overlap |
| Readonly ordinary disk-init | 12 | The same matrix with readonly backing media |
| Process identity and terminal exit | 6 | Both boards, exit and exit-group variants, original descriptor and process observations |
| Native PIT timer service | 4 | Both boards and ext2 sizes, two stopped observations, IRQ interleaving and resumed idle service |
| Total | 34 | 1,074 syscall entries and 1,068 returns; the six terminal exits do not return |

These are required counts for a complete new execution, not results claimed
by installing the adapter. They correspond to four consumer campaigns. The
83-target current workflow inventory, default-runtime promotion, real task
reclamation, SMP and whole-Linux acceptance remain separate gates. A saved
runtime103 campaign or the runtime102 eight-case fault campaign supplies no
execution credit to this matrix.

## Report and module roles

`disk_init_fault_controls_matrix_support.py` loads the candidate verifier from
the source pathname retained by the actual runtime102 report. Before loading,
it requires exactly one matching source role and compares the retained bytes
with the reviewed implementation in the new checkout. The verifier and its
builder support must come from one original source root. An already imported
module from a different root is refused rather than replaced.

The candidate verifier checks all original candidate and baseline artifacts.
The adapter then binds the baseline verifier, guest support, ordinary observer,
process observer, timer observer and disk-fixture module to that baseline's
source tree. The reusable matrix observer and strict QMP reader have their own
recorded identities. The resulting selection receipt includes both report
identities, the candidate image, every module role and their distinct native
object counts. No 101-object report is synthesized for the candidate, no
validator function is replaced, and no historical report is rewritten.

The runner uses the existing complete stimulus, exact QEMU argument,
QMP-journal, CPU/PIC and physical-memory checks. Saved replay executes the
original whole-state observers again in a temporary output directory. It
checks the complete artifact inventory before and after replay, every source
snapshot, all nine tool identities and the saved case reports. Timer replay
retains the complete two-boundary comparison and corruption controls.

The selection adapter does not relocate a saved native build. Its original
build source, baseline, compiler, native objects and qualified QEMU remain
required at their recorded paths. A new checkout may supply the adapter while
those immutable build dependencies remain in place.

## Run

Run the adapter controls:

```sh
make -f tools/disk_init_fault_controls_matrix.mk \
  test-disk-init-fault-controls-matrix-unit
```

Run the complete new matrix:

```sh
python3 -I -S -B tests/test_guest_disk_init_fault_controls_matrix.py \
  --runtime-report /absolute/runtime102/report.json \
  --qemu /absolute/qualified-qemu/run-qemu \
  --qemu-binary /absolute/qualified-qemu/usr/bin/qemu-system-x86_64 \
  --output /absolute/new-runtime102-baseline34
```

The equivalent make target is `test-disk-init-fault-controls-matrix` in the
same fragment. Its variables are `FAULT_MATRIX_RUNTIME_REPORT`,
`FAULT_MATRIX_QEMU`, `FAULT_MATRIX_QEMU_BINARY` and `FAULT_MATRIX_OUTPUT`.

`--smoke` selects one readonly PC workload. `--case NAME` selects exact cases;
`--group writable`, `readonly`, `process` or `timer` selects original groups.
These modes are mutually exclusive. Report-option abbreviations, unknown cases
and repeated selections are rejected. Every output directory must be new;
failed attempts keep their files and failure report.

Replay an existing result without new guest execution:

```sh
python3 -I -S -B tests/test_guest_disk_init_fault_controls_matrix.py \
  --verify-report /absolute/new-runtime102-baseline34/report.json
```

Only a passing complete case inventory with the exact totals can set
`full_baseline34_matrix_qualified`. Every report retains
`runtime_qualified: false`, `full_runtime_consumer_matrix_qualified: false`
and `default_profile_changed: false`. Readback reports zero new guest,
compiler and native host executions.

## Adapter validation

The 16 local control tests pass. They check independent matrix totals, subset
promotion refusal, changed images and inventories, wrong runtime schemas,
report-option abbreviations, duplicate JSON keys, nonfinite values, missing
or ambiguous source roles, changed code with recomputed receipts and
conflicting imported module roots. These copied-data and small-source tests
provide no native or QEMU execution credit. Actual campaign qualification is
recorded separately when the new run and saved replay pass.
