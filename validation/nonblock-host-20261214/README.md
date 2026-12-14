# Observed ordinary NONBLOCK host validation

## Result and exact source

The GitHub Actions job completed successfully for source commit
[`506516d3af60f22a36f3b9a797a5c1bb312c3b2c`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/506516d3af60f22a36f3b9a797a5c1bb312c3b2c).
This is an observed standalone ordinary-component and Linux-host campaign.
It does not qualify the architecture callback, privileged providers, a guest,
or the full Linux implementation.

- [Run 49275154394, attempt 1](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49275154394).
- [Job 151603270300](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49275154394/job/151603270300).
- Workflow: `.github/workflows/native-hia-nonblock-host.yml`.
- Job: `native-hia-nonblock-host`.
- Recorded start: `2026-12-14T12:03:46Z`.
- Recorded completion: `2026-12-14T12:07:16Z`.
- Final receipt: `2026-12-14T12:07:01.2062296Z`.
- Every recorded job step, including the compiler reproduction, native build,
  ordinary host campaign, receipt checks, and evidence upload, completed
  successfully.

The source commit fixes the host fixture's original router-state initialization.
This run is the successful rerun after that change. It provides no retroactive
PASS for the earlier failed fixture campaign.

## Observed execution and record counts

The final CI receipt is retained verbatim as [ci-receipt.json](ci-receipt.json).
The categories below keep calls, fixtures, and replayed records separate.

| Observed category | Count |
| --- | ---: |
| Original owner entry calls | 36,459 |
| Separately compiled source-control entry calls | 27 |
| Total owner entry calls | 36,486 |
| Original top-level router calls | 16,396 |
| Fresh Linux host fixtures | 604 |
| Explicitly tested Linux host calls | 1,208 |
| Controlled middle fixtures | 1,750 |
| Complete saved records | 87,424 |
| Guarded root blobs reread | 85,789 |
| Complete guarded owner bytes per exact-shape call | 123,296 |
| Source inputs bound by the host report | 186 |

The 87,424 saved records comprise 36,486 owner records, 16,396 router records,
32,792 layout records, and 1,750 fixture records. Layout/fixture records and
readback are not additional owner or router executions. The replay completed
with status `PASS`, checked all 27 controls, and reported zero new native,
Linux, or guest executions.

The final receipt identifies the full native report as 69,328 bytes with
SHA256 `574b31df0188eba20e217d4f311e011ae9c0390846609f29e601726db014c5f0`,
and the full host report as 2,707,793 bytes with SHA256
`5f84ad8e10404d5df2116ef43834cae332995ac58f84e05629f3e76f39d36516`.
Those full reports and the retained inputs, original/control objects, roots,
traces, replays, and compiler directories belong to the uploaded artifact.
The small receipt in this Git directory does not substitute for that inventory.

## Native graph, original-provider custody, and standalone stack

Both owner exports were compiled under the unchanged released compiler chain:

- `native_disk_init_nonblock_begin`.
- `native_disk_init_nonblock_end`.

The combined ordinary graph contains 24 objects, 55 ABI records, and 36
relocations, admitted by the existing capacity-24 gate. The receipt confirms
that all 23 original router objects were preserved and that source inputs,
tool binaries, objects, and loaded text were reread.

The unchanged stack checker measured an export maximum of 6,520 bytes for
`native_disk_init_nonblock_end`, or 6,528 bytes including one real call return
slot. The existing policy yields `3 * 6528 + 4096 = 23680 <= 65536`.
The begin export is 4,632 bytes, or 4,640 including that slot. The standalone
graph has 27 reachable functions.

This bound is explicitly standalone-only. The final receipt retains
`actual_syscall_stack_not_proved_here=true`,
`callback_stack_proof_required=true`, and
`full_runtime_stack_proof_required=true`. It does not include an architecture
callback entry or qualify a later composed syscall/fail-stop path.

## Scope that remains unqualified

The job reports all three privileged-call counters as zero, and zero guest
executions. It retains `callback_stack_qualified=false`,
`runtime_qualified=false`, and `full_linux_acceptance="HOLD"`.
Host transport and controlled middle fixtures do not become executions of an
original privileged bridge. A later runtime still needs its own source
binding, physical root verification, complete stack proof, and guest results.

This evidence commit changes only JSON, Markdown, and the retained text job
log. It runs no new native or Linux campaign and changes no source, test,
compiler lock, gate, stack policy, workflow, or Git ref.

## Retention and provenance

The complete job log is retained byte-for-byte, including its leading UTF-8
BOM, as [job-151603270300.log](job-151603270300.log). Its identity is:

- 159,697 bytes.
- SHA256 `a9545f0e9f8c643717f6bb4515a022415d1a03cd8954f5b73b1b609b6b8f0a7d`.

The original one-line final receipt is extracted without changing numerical
tokens. [printed-json-observations.json](printed-json-observations.json)
retains the 16 complete one-line JSON outputs together with their original
timestamps and JSON text. These lines include compiler/build/host summaries;
they are not 16 independent component campaigns.

The artifact API and the upload log agree on the following identity:

| Field | Observed value |
| --- | --- |
| Artifact ID | `16749880388` |
| Name | `native-nonblock-host-506516d3af60f22a36f3b9a797a5c1bb312c3b2c` |
| Bytes | `114199275` |
| SHA256 | `3121caed0860ca2ad97bc94d7d91ce584c3e4a659f0248e7b3d842b8bfced92d` |
| Created | `2026-12-14T12:07:13Z` |
| API expiry | `2026-12-21T12:07:02Z` |
| Expired when observed | `false` |

[Artifact link](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49275154394/artifacts/16749880388).
The ZIP was not downloaded or independently rehashed during this evidence
collection; its byte count and digest are the matching upload-log/API values.
The finite Actions retention remains distinct from permanent Git evidence.

[run.json](run.json), [jobs.json](jobs.json), [artifacts.json](artifacts.json),
and [source-commit.json](source-commit.json) retain the API metadata.
[manifest.json](manifest.json) records the exact bytes and SHA256 of all other
files changed by this evidence commit, including the two documentation
updates. The evidence applies to the tested source commit, not automatically
to a later branch or main revision.
