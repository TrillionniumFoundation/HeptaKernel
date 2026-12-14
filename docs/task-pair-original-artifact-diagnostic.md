# Read the original task-pair failure artifact

This is a one-off read-only diagnostic for run 49410446648, job 152083943329,
source 21b64de2ffac51d481bb7a11da88472b279b3f2e and original Actions artifact
16816879800. The original 73,990,385-byte ZIP must match SHA256
90fc4d30a5a0b4f18baa72f1f3ee2a54f88554678015222b95f64516d5072516.

The original run passed its five released compiler stages, three-object
native graph, eight full static images, eight pure models and complete
preflight. It then started the normal guest matrix. The driver observed
its serial success marker but failed while requiring the literal
TSS64-busy label in QMP register text. The original log proves at least
one guest launch; exact started-guest counts and owner observation limits
must come from the retained attempt and failure report. They are not
assumed by this diagnostic.

## Fixed original inputs and read-only behavior

The tool requests only the named repository's fixed run, job and artifact
metadata and the fixed artifact download endpoint. The ordinary Actions
token has contents:read and actions:read. It is sent only to api.github.com.
The API's signed download redirect is followed without the repository
token, and the full archive size and SHA are checked before any member
is interpreted. Signed URLs and authorization headers are not recorded.

The tool reads the ZIP central directory, checks names/types and records
the complete member inventory. It copies only original failure-report,
attempt, QMP, serial, CPU, interrupt and process-output members as inert
bytes. Each selected member has its size, SHA256 and original ZIP CRC
recorded. The complete original ZIP is retained alongside those selected
files; unselected entries are not decompressed or claimed individually
read back.

For each original info registers request, the matching QMP response is
saved in full. Its original TR line and complete register text are printed
as JSON strings preserving line endings. The parser does not interpret,
normalize or accept the TSS descriptor label. No existing oracle assertion
is changed. Missing CPU or memory-dump files are recorded as absent rather
than synthesized. The diagnostic reads no live CPU or memory.

## Execution and qualification boundary

The workflow installs no compiler or emulator, runs no existing source
producer, loads no native library and launches no QEMU process. Its own
new compiler, native subject and guest counts remain zero. Historical
counts in the retained old report are separate fields. A successful
diagnostic means only that the exact original archive and selected
observations were read; it does not qualify the failed guest, the task-pair
matrix, default wait4, resource reclamation or general scheduling.

This workflow is manually callable and triggers only on
codex/task-pair-artifact-diagnostic-* branches. That pattern deliberately
does not match the normal task-pair matrix's feature branch pattern.
It is a temporary original-evidence reader, not a new runtime test or a
replacement for any existing test.

All original ZIP bytes, selected raw files, decoded response text, complete
inventory, API metadata, diagnostic source snapshots and exact-source
checks are retained in the uploaded artifact. The final receipt rechecks
every output and source hash. The source checkpoint alone makes no claim
that this readback has already run.
