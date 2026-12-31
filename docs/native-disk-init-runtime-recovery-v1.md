# Resume runtime101 from frozen native objects

This driver completes the original runtime101 tail in a **new output tree**.
It preserves the interrupted report, its objects, its images and every original
producer/verifier source. Guest qualification and full Linux acceptance remain
separate. The admitted starting state is the existing `BUILDING` runtime report,
its complete `COMPILED` 101-object native report, source/tool snapshots, the
linked-image receipt and the saved callback-stack proof. Their presence records
an interrupted attempt and does not grant completed verification credit.

## Preserved original gates

The worker pins the original builder bytes and extracts its post-compilation
statements from the Python AST. All 40 original report-update fields, every
assembly check, transport binding and four stack expressions remain present.
The only argument substitutions send three assembly logs to `runtime101/assembly/`
and the original link output to `runtime101/linked/`. An AST inverse checks those
four substitutions, keeping both `undefined` command logs intact.

| Stage | Actual operation |
| --- | --- |
| Native | Original `native.verify_build` over the frozen native report. |
| Assembly | Original assembler, disassembler, undefined-symbol set, 25 relocations and source checks. |
| Link | Original `native.link_native`, native validation, sealed link, conversion and whole-image binding. |
| Bindings | Original physical, call, resource and transport expressions. |
| Four stack stages | Each unchanged original `.prove` expression in a fresh process. |
| Finish | Original remaining report fields and callback-proof file. |
| Verify one | Unchanged original CLI `--verify-only` over the new `BUILDING` report. |
| Manifest | Original completion fields and manifest, producing an unpublished candidate. |
| Verify two | Unchanged original CLI `--verify-only` over that exact candidate. |
| Publication | Complete source/tree/artifact readback, then replace the new report only. |

The standalone fault/syscall/callback stack qualification CLIs already require
a complete runtime report. The recovery therefore invokes their original
`.prove` expressions as the original build does, and then executes both full
original verifications without replacing any validator.

Each worker is an explicitly recorded, byte-identical copy of the repository
worker source under the new output. It imports the original builder without
changing the module registry, functions or native source inventory. Recovery
code has its own bound snapshots. Both original verification CLIs run in
further fresh processes whose supervisor does not import the native graph.
Raw commands, actual exit codes, stdout/stderr, monotonic times and Linux peak
RSS in KiB are retained. The existing process-group cleanup helper retains
ownership of each stage leader. Original verifier deadlines remain 7,200 seconds;
the enclosing worker gets 7,380 seconds for cleanup and diagnostics.

## Execute

```sh
/usr/bin/python3 -I -S -B tools/recover_disk_init_runtime_v1.py \
  --interrupted-report /absolute/interrupted/runtime101/report.json \
  --output /absolute/new/runtime101-recovery
```

Use a fresh filesystem directory with adequate space. A separate ext4 output
avoids adding tmpfs pressure; this driver does not diagnose an earlier SIGKILL.
`OUTPUT/report.json` is the recovery receipt. Success is `RECOVERED_BUILT` and
names `OUTPUT/runtime101/report.json` as the new verified runtime report for
existing composition tools. `OUTPUT/recovery/` retains custody, source snapshots,
commands, worker code and all stage results. The original failed directory is
checked completely, including bytes, file modes and modification timestamps.

A failed output is retained and cannot be reused. The candidate becomes the
new runtime report only after both original verifications and final readbacks.
The original interrupted report is never relabeled `BUILT`.

The recovery performs zero HIA compiler executions. It performs one new assembly
compiler execution, one sealed native link and one ELF conversion using the
recorded tools and frozen native objects. It starts no guests, installs no
default and retains `full_linux_acceptance=HOLD`. Source/protocol tests alone do
not establish that a real graph has been recovered.
