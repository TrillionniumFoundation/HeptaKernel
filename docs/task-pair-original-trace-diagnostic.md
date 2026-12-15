# Original fourth task-pair IRQ trace diagnostic

This diagnostic reads a fixed, already failed normal-guest artifact and evaluates
only the byte-identical Python transition function on the original recorded
inputs. It does not compile, load native objects, launch QEMU, invoke a
disassembler, or rerun the guest. A successful diagnostic means the original
data and the diagnostic comparisons were retained; it is not a task-pair,
scheduler, default wait4, or Linux qualification result.

## Fixed original observation

The original source is
[88252d53af14f0663251b775488cfede2f0b786e](https://github.com/TrillionniumFoundation/HeptaKernel/commit/88252d53af14f0663251b775488cfede2f0b786e).
[Run 49424257729](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49424257729),
job 152132355119, completed with failure. The exact artifact is:

| Identity | Required value |
| --- | --- |
| Artifact ID | 16827180001 |
| Original ZIP bytes | 74,106,373 |
| Original ZIP SHA256 | 390690b7884bb2749f5b5b546d03d8dac4ab64ea0a62a2dee069a7fb28d56719 |
| Regular ZIP members | 4,252 |
| Image report bytes | 4,592,302 |
| Image report SHA256 | 42079f631b06d6af041debe729548bc89fd73de137ae5e7065524fc40b21441b |
| Prepared report bytes | 114,084 |
| Prepared report SHA256 | 54e0b15c5d35c857ce3d75990f3a5844eb08387ac46da03f782adef861cd0b69 |

The original API job log records successful steps 10 through 16 and failure in
step 17 at the unchanged complete-trace equality for case
p0-s0-e60, index 1, event irq. The source comparison had passed row 0 before
reaching this equality. At least one guest was started. Its complete owner count
is not qualified by this failure; the diagnostic preserves the original report's
unknown count rather than interpreting a serial PASS message or a trace counter
as full acceptance.

The original failure and its complete API log are retained separately under
validation/task-pair-normal-fourth-failure-20261214/.

## Readback and source binding

The repository token is sent only to four fixed GitHub API read endpoints for
this repository, run, job and artifact. The signed ZIP redirect uses a fresh
request without that token. The full ZIP size and SHA256 must match before any
member is inspected. Member names, types and duplicates are checked; members are
read as data and saved without executing anything from the archive.

The diagnostic saves the original report, attempt, QMP journal, register text,
serial and interrupt logs, four physical dumps, both linked ELF forms, the
prepared model, and the complete 178,176-byte trace reservation. Exact CRLF bytes
and the independent live GDT bytes remain available.

Before importing the current checkout's pure Python oracle, the diagnostic
requires all 208 original observation source inputs to equal both their original
hashes and the archived prepared snapshots. The 203 image-source entries must
be the same subset and also equal all archived image-source snapshots. Thus
411 original snapshots are compared. Each source also receives a Git-blob SHA1
in the readback report. The three imported modules are individually rebound to
that verified set: task_pair_normal_oracle, check_disk_init_boot_stack, and
virtio_blk_legacy_support.

The original oracle, stack checker, assembly, compiler locks and guest workflow
are not modified. The diagnostic's three new files are a separate source closure.
An audit hook rejects subprocess, process-spawn and ctypes loading events after
the original-source check. The only semantic entry invoked is the ordinary
Python transition(kind, raw, authority, page), along with its pure byte-model
helpers. ELF parsing reads data; history(), UserCPU.until(), and the
subprocess-backed instruction decoder are not called.

## Exact comparisons and their limits

Each complete 11,136-byte record is partitioned without dropping bytes:

| Region | Half-open byte range |
| --- | --- |
| Header | [0, 64) |
| Raw CPU frame before | [64, 224) |
| Authority before | [224, 1504) |
| Parent page before | [1504, 5600) |
| Raw CPU frame after | [5600, 5760) |
| Authority after | [5760, 7040) |
| Parent page after | [7040, 11136) |

The unhinted prepared model is retained and compared by region, including every
different byte. Its IRQ preparation stops at the fixture barrier without an
observed RIP. The strict original runtime history instead uses the actual IRQ
RIP as a hint while independently interpreting the bound user instructions.
Therefore a difference from the unhinted prepared row is diagnostic context,
not automatically the mismatch that caused the original failure.

A second comparison supplies the actual raw frame, actual before-authority and
actual before-page to the same-source Python transition. It compares the
computed action, complete after-authority and complete after-page, plus the
header derived from original linked symbols/configuration. The raw and before
roots in that comparison are declared supplied inputs. Their inclusion in a
complete reconstructed row does not grant independent instruction-history
credit. A model assertion is retained as MODEL_REFUSAL rather than silently
normalized, and no model result changes the original FAIL.

Adjacent recorded authority and page roots are compared separately. The
complete linked user bytes, immutable loaded sections, raw trace counter and
unused tail are retained or compared. All u64 frame/header values printed in
JSON use hexadecimal strings to avoid loss in downstream number parsers. The
original complete IRQ row and unhinted reference row are printed and saved;
complete per-region byte differences and all transition rows are retained.

## Execution and evidence accounting

The report distinguishes:

- Original started guests and unknown original owner entries.
- New pure Python transition attempts and any model refusals.
- Zero new compiler invocations, native subject entries, guest executions,
  deliberate faults, protected-memory probes or modified-code executions.
- No reexecution of the original strict history comparison.
- No independently observed native-provider entry counts.

The diagnostic requires the original source set and all output files to reread
identically. The full original ZIP is retained, together with all selected
members, source snapshots, trace partitions, comparison reports and API
metadata. The workflow always uploads these directories, including after a
diagnostic failure.

## Invocation

The dedicated workflow is task-pair-trace-readback.yml and uses only read
permissions. Its feature-branch pattern does not trigger the normal task-pair
matrix. The command is:

~~~sh
python3 -I -S -B tools/diagnose_task_pair_trace_artifact.py \
  --output build/task-pair-trace-artifact-diagnostic
~~~

This is authored diagnostic code. Its own run, original-data extraction and
pure-model results remain pending until the fixed artifact has actually been
read. No trace, state, flags, stack budget or guest acceptance condition is
relaxed by this checkpoint.
