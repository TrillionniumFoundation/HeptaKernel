# Independent audit of the saved CCITT/ITU campaign

`tests/audit_linux_crc_ccitt_itu_v1_saved.py` adds an independent check of the
published `validation/native-linux-crc-ccitt-itu-v1-20261230` evidence. It does
not change the original driver, cases, replay entry, native Make fragment or
their source closure. The report, published summary and 300-member manifest
are bound by their complete byte counts and SHA256 values in the new auditor.

The historical campaign has 398,742 HIA returns and 398,688 original C calls,
plus two separately recorded intentional protection faults. Those counts stay
historical. This audit permits five static `objdump` processes: the original
correct module and its four recorded incorrect controls. It performs no new
HIA or C calls, compilation, target-library loading, guest boot or protected
fork. Full Linux acceptance remains `HOLD`.

## What the additional check establishes

The saved observation lines, case fields, protected results, counters, scope
flags and file identities receive explicit type checks. An unsigned integer
must have Python type `int`; `False`, `True` and floating-point numbers cannot
pass by comparing equal to an integer. HIA observations retain all 64 bits.
Admitted C results must be unsigned 16-bit integers; a refused C call remains
`null`. Boolean scope flags must have type `bool`. Duplicate JSON keys and
nonfinite numeric constants are rejected. The original records are read
unchanged; the auditor does not substitute model-generated observations.

The auditor checks all 300 retained archive files and all 105 original source
files, including modes, before and after calling the original `verify_report`.
Local Python helpers are imported from their bound source bytes with a custom
source loader, without reading or writing local bytecode caches. The original
verifier retains responsibility for the complete recorded schedules, correct
and incorrect implementation results, owners, tables, C provenance and stack
checks.

An independent Python audit hook is installed before importing the original
driver. It permits the one process-scope `ctypes.PyDLL(None)` initialization
performed by the standard library and records it separately. Target-library
loads, symbol lookups, native execution boundaries and other process creation
are denied. Each allowed decoder must originate in the unchanged original
decode function and match the bound executable, exact argument vector and
complete text of one of the five retained ELF files. Actual `Popen` objects,
PIDs and exit statuses are retained. If Python emits an underlying
`os.posix_spawn` event for the same `Popen`, it is correlated and recorded
without counting a second process.

The lower spawn event may represent the validated inherited environment as
`None` (observed on Python 3.13) or as an equivalent mapping. Both forms must
belong to the same original Popen, whose environment argument must be `None`.
The current environment and any explicit lower mapping must match the private
snapshot taken at that Popen event. Environment contents are never written to
the audit journal or receipt. This narrowly corrects the first audit's
pre-spawn rejection of `dict(None)`; that failed attempt and its original
source remain separate evidence.

SIGTERM and SIGINT are recorded without interrupting child construction,
cleanup or terminal writes. Cancellation is checked at phase and process
boundaries. The original decoder's 60-second timeout is unchanged; a signal
received during that operation is handled when it returns or reaches that
timeout. Every held child is then checked and, if still live, killed and
waited for with a 10-second bound. Cleanup errors and cancellation are retained
in the new result. A signal received during the first terminal write forces a
second, failed terminal receipt. Cancellation is then sealed after all subject
work and child cleanup; no later check can produce an unrecorded failure exit.
A cancelled audit cannot report `PASS`.

## Invocation

Use a fresh Linux CPython process with isolated imports, no site initialization,
no bytecode writes and assertions enabled. The original report must remain at
its recorded campaign path. Its native/C build trees, 105 source files and
referenced tools must also be available at their recorded paths. Use a fresh
output directory outside all retained trees and the original source checkout.

```sh
python3 -I -S -B tests/audit_linux_crc_ccitt_itu_v1_saved.py \
  --report /workspace/scratch/cf5004cdb9a7/hk-ccitt-native-campaign-r2/report.json \
  --summary validation/native-linux-crc-ccitt-itu-v1-20261230/summary.json \
  --members validation/native-linux-crc-ccitt-itu-v1-20261230/archive-members.json \
  --output /absolute/fresh/output/ccitt-itu-saved-audit-r1
```

The new output contains `report.json` and `execution-audit.jsonl`. A successful
receipt binds the original saved result and distinguishes it from the new
scope: five decoder processes, zero new compiler processes, HIA/C calls and
guest calls. Source, retained-file, decoder, ELF, interpreter and auditor
identities accompany the result. Failure preserves the error, traceback and
available audit events in the fresh output. Input-pin and output-path failures
before output creation do not create a report.

`tests/test_audit_linux_crc_ccitt_itu_v1_saved.py` contains sixteen small
type/event tests. They use handmade dictionaries, synthetic audit events and
a fake process for cleanup checks. They do not import the old driver, install
the runtime audit hook, decode a file or execute a target. The actual saved
audit additionally rejects bool/float corruptions of in-memory copies of the
retained records; it never writes those corruptions to the evidence.

```sh
python3 -I -S -B tests/test_audit_linux_crc_ccitt_itu_v1_saved.py
```

Neither this new source nor its test declarations alone constitutes a saved
audit result. Only a completed receipt from the exact retained evidence can
establish that additional file-readback check.
