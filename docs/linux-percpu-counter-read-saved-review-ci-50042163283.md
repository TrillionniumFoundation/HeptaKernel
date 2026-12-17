# Original saved read-counter review: run 50042163283

## Actual outcome

The existing saved-data CI ran once at source commit
`128ffbd407bdadd1006c3cf4d771010224e6499b`. Run 50042163283 and job
154266859331 completed successfully; all ten job steps succeeded. The one
original bound Python reviewer exited zero after 0.414736 seconds. It reviewed
1,080 ordinary records and six pre-entry alias refusals, 1,086 saved records in
total, with 2,172 original attempt-ledger events.

This was a saved-data review. It did not rerun the HIA source model, compiler,
native subject, provider, linker, library or guest. The recovery described here
also made none of those calls.

The exact original child report is
`a1c27941eac3e3435d3ed8b2419b03488460ce19` (16,306 bytes), with status
`SAVED_DATA_NUMERIC_REVIEW_PASS`. The exact parent report is
`3fe231fc37f0b8d76d0c2c0652404f9f84091028` (24,110 bytes), with status
`PASS`. Both are preserved as original raw JSON; neither was regenerated.

## Complete original bytes

The full official job log, including its original UTF-8 BOM, is 2,325,550 bytes
with Git blob `857e98f92faa537fc6f09e76dc330dd1cc1923e0`.
Four original FILE markers and 542 PART markers reconstruct the archive,
archive manifest, parent report and child report. Each complete raw export
matches its declared byte length, SHA256 and Git blob identity.

The original gzip is 1,606,916 bytes, Git blob
`61513819a1b940e340fe34d93ffbc3e4156326bf`, SHA256
`5b63bd39ed08d279984ec82e00a4f6539d8e3fa7c573c465df8d63c33f02424b`.
Its complete DEFLATE stream, CRC32, ISIZE and tar termination were checked.
The tar is 3,338,240 bytes with 42 regular members containing 3,295,666 payload
bytes. Every member's full bytes, hash and original mode match the original
manifest and the parent inventory.

| Original archive category | Regular members |
|---|---:|
| Exact source copies | 29 |
| Exact original model evidence files | 6 |
| Child report and complete checked-records JSONL | 2 |
| Original stdout and stderr | 2 |
| Original invocation start and result | 2 |
| Parent report | 1 |
| Total | 42 |

All archive member modes are 0600. All 29 source copies were compared with the
complete files fetched from the exact CI source commit, including the bound
reviewer, collector and workflow. The six evidence copies also equal their
fixed original repository bytes. These two groups total 605,590 and 1,825,005
bytes respectively.

The original stdout has ten progress records, 100 through 1,000, followed by
the final 1,086-record summary. Stderr is empty. The raw invocation records
retain the exact argv, empty PATH, LC_ALL=C, PYTHONHASHSEED=0, 2,400-second
timeout, one spawn attempt, one process start, elapsed time and zero exit code.
No process record was inferred from a later summary.

## Original record linkage

The complete checked-records file is 820,948 bytes, Git blob
`37fd78113d219277ca3a3d24cfdbe8cf029613be`. Every one of its 1,086 lines
was read and linked by exact original-row byte identity to the original source
model trace and original row index. Global indices and names cover the
complete ordered records; each has its matching original pair of ledger
events.

The six archived evidence files also retain the earlier model's original
617,294-byte gzip. This recovery checked that complete gzip and all 51 original
members, then read its full 4,451,125-byte saved case trace. No HIA or numeric
oracle was reexecuted. Complete allocation hashes, unchanged read-only input
and guards, the original expected-output bytes, saved access-receipt fields and
checked-record references were compared as stored data.

The recorded ordinary allocation total is 156,256 bytes; the six alias rows
account for 1,536 allocation bytes. The stored status counts are 970 success
and 110 shape refusals. The original source-model receipts contain 281,992
steps in aggregate, maximum 294 steps and depth two. These are earlier saved
model observations, not newly executed model work.

## Storage and one explicit transport follow-up

The original gzip was actually created in Git using `encoding=base64`.
The ready tree includes both `evidence.tar.gz` and
`evidence.tar.gz.b64`. The latter is Git blob
`a7f036c50e7045055eb10a42563ac05765507409`; its entire raw text was read back
from Git and decoded again to the exact original gzip bytes.

The UTF-8-only GitHub `fetch` and `fetch_blob` tools reject direct binary
reads. The latter indicates that a path-based `fetch_file` with
`encoding=base64` is the supported readback after a repository revision
contains the binary path. The package therefore records the binary creation
as complete and that direct binary-path readback as pending. It does not
mislabel a computed blob identity as an uncreated object. The verified full
base64 transport already preserves every original byte.

The outer GitHub Actions ZIP is identified by official API metadata only:
artifact 17111261431, 3,229,670 bytes, SHA256
`9397dc4ac69334026b3000584e102767a119fdd081f392c124403cf01ae1e212`.
It was not downloaded or independently hashed in this recovery. Complete
inner archive custody is established by the original log exports and retained
raw bytes, without making a claim about an unobserved outer ZIP.

## Scope

The independent custody report and byte observations are under
`validation/linux-percpu-counter-read-saved-review-ci-50042163283/`, together
with the original API responses, raw log, reports, streams, invocations,
checked records and the two archive representations. The saved generic byte
utility and UTF-8 decoder describe the data operations used for recovery; no
project source, HIA interpreter or candidate program was imported.

This result qualifies the saved finite numeric records. It does not
authenticate CONFIG_SMP, export selection, a live count producer, CPU/lock
state, a physical atomic READ_ONCE, memory ordering, SMP synchronization,
counter mutation or vm_committed_as publication. Runtime activation remains
false and full Linux acceptance remains HOLD. No refs or CI were changed by
this recovery.
