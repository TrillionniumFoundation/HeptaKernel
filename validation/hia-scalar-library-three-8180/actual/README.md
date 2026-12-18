# Selected bit-scan and reciprocal: actual ordinary build

The selected `bit-scan,reciprocal` ordinary build passed once. ROOT's
fixture terminal `f51a8f` and Make terminal `b611e5` both exited 0.
The [complete fixture report](fixture-report.json) records twelve cases:
eight acceptances, four rejections, two CLI entries, one intercepted build
dispatch and zero attempted subprocesses. The separate
[build report](report.json) records exactly four HIA compiler processes,
all with exit 0 and empty stderr.

| Selected component | Complete object bytes | Text bytes | Metadata bytes | Typed exports |
| --- | ---: | ---: | ---: | ---: |
| bit-scan | 3,424 | 1,607 | 992 | 3 |
| reciprocal | 3,320 | 1,822 | 672 | 2 |
| Total | 6,744 | 3,429 | 1,664 | 5 |

Both outputs equal the previously qualified objects in their entirety.
They contain no imports or relocations. Both stdout files for each
component equal its complete object, and all four stderr files are empty.
The retained compiler stdin files equal the original HIA sources.

## Complete custody

The data-only capture `84670f`, exit 0, preserved every file in the
new task root. The [custody report](custody-report.json) and
[before inventory](before-inventory.json) account for forty regular files
and twelve archived subdirectories: fifty-two USTAR members. All twenty-four
preflight files remain unchanged; the sixteen added files contain both
reports, the retained compiler and manifest, two exact stdin copies,
eight complete streams and two objects. The source root directory's mode
is recorded separately. No original file was overwritten during capture.

The [canonical Base64 archive](originals.tar.gz.b64) decodes to a
261,881-byte gzip archive and a 1,239,040-byte USTAR stream.
The raw gzip is also saved as [originals.tar.gz](originals.tar.gz).
Every member's complete bytes, mode and integer-second modification time
were checked. Nanosecond observations remain in the inventories.
UID/GID zero and empty owner names are deterministic transport fields;
they do not claim original ownership. The independent
[saved-byte review](saved-byte-review.json), using
[the frozen verifier](verify_saved_archive.js), checked all fifty-two
members again without running a candidate or extracting a subject.

All five tools match their preflight bytes, paths, modes and allocations:
Python, GNU Make, Bash, Make's `/bin/sh` target and the restored original
compiler. The complete source snapshot and tool observations are equal
before and after capture. The capture required a 128 MiB available-space
floor, kept a 10 MiB reserve, and observed 1,390,985,216 available bytes at
completion. Its fourteen files use 2,314,240 allocated bytes. This is
observed storage accounting, not a filesystem quota.

The [original ROOT receipt](original-execution.json),
[capture terminal](capture-original-execution.json),
[light read](light-original-execution.json) and
[complete archive readbacks](capture-full-readback-executions.json) retain
the genuine requests and terminals. The receipt's original archive-pending
field remains unchanged as a historical observation; this full result
supplies the later completed archive. Methods and full positive/inverse
relations are retained alongside the outputs.

## Scope and preserved history

This campaign selected only the two new entries. It recompiled neither
`generic-qualified` nor a primary component. The three-entry supplemental
`all` build remains unexecuted. The earlier generic two-call build,
primary ten-entry twenty-call build, original source checkpoint and prior
failure or unknown records retain their separate identities and scopes.
No historical compiler or native campaign was replayed.

The primary ten-entry manifest, complete original generic row, Python
builder, Make module and ten-component/twenty-call invocation limits
remain unchanged. Each compiler retained its 120-second communicate and
CPU limits, 2 GiB address-space limit, 1 MiB regular-file limit and zero
core-file limit. Direct compiler children are the observer's ownership
scope; this is not a hermetic SDK or a descendant sandbox.

The previously published native returns—699,840 for bit-scan and 284,263
for basic reciprocal—are existing component evidence. This build performs
no GCC, linker, native, guest or bootstrap execution and adds no native
coverage. Basic reciprocal keeps its positive-divisor canonical packed
descriptor contract; no C struct ABI, zero divisor or arbitrary descriptor
claim is added. Full Linux acceptance remains HOLD.

The [summary](summary.json), [manifest](manifest.json) and [READY](READY.json)
bind the complete actual package. Updated user documentation has a
[full reversible source relation](document-relation.json).
