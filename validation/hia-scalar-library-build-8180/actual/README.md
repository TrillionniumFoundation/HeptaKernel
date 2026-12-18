# Observed generic scalar ordinary build

ROOT completed one 20-case data fixture and one selected Make invocation for
`generic-qualified`. The fixture passed with 11 acceptances, nine rejections
and zero `Popen` attempts. Make obtained exactly two HIA compiler processes;
both exited 0 with empty stderr, and both complete outputs equal the original
qualified 4,264-byte object. It contains 3,137 text bytes, 352 metadata bytes,
one export, no imports and no relocations.

The [original execution receipt](original-execution.json) retains ROOT's
read-only admission `42978f`, fixture `c6ee93` and selected Make `bd3eb9`,
all exit 0. The complete [fixture report](fixture-report.json) records three
actual CLI entries, including one intercepted build dispatch. Make forwarding
was checked as source in that fixture; the separate Make phase performed the
two real compiler calls in the [build report](report.json).

## Complete preserved result

The [canonical Base64 archive](originals.tar.gz.b64) decodes to a 250,207-byte
gzip and a 1,208,320-byte USTAR. Its 47 members comprise all 38 regular files
and nine directories from the actual task root. Every original admission
input remains byte- and mode-identical: 28 old files plus ten new files.
The archive includes the exact compiler stdin, both complete stdout streams,
both empty stderr streams, the emitted object, compiler copy, both reports
and the materialized source/request/preflight records.

The [custody report](custody-report.json) preserves full before/after
inventories and five tool identities. Full post-execution bytes of the
restored original compiler, Python, GNU Make, Bash and Make's resolved Dash
shell match preflight. The capture method never executes a candidate,
compiler, native image or guest. The unique capture terminal is `a2badd`,
exit 0; all eight complete archive-reader results are retained in
[capture-reader-records.json](capture-reader-records.json).

The frozen [independent JavaScript data verifier](verify_saved_archive.js)
checked every USTAR header, member path, complete file byte array, file mode,
padding, all 28 old input identities and all ten new files. It also joined the
complete reports, four streams, retained source, original object Base64 and
five tool identities. The [full result](archive-data-review.json) is PASS.
Its canonical-object claims bind the existing qualified object; the verifier
does not run the compiler or native code.

USTAR preserves file/directory modes and original integer-second mtimes;
the inventories preserve complete observed nanosecond timestamps. UID/GID
zero and empty owner names are deterministic transport fields, not a claim
about original ownership. The source root mode is recorded separately.
The sibling capture directory is outside this 38-file source archive;
its complete method, relation, original terminal and reader records are
separate delivery leaves.

## Physical accounting

The source task contained 1,171,937 logical file bytes and
1,249,280 allocated file bytes. After the final report, the sibling capture
contained 13 files and 2 directories, using
2,215,693 logical and 2,228,224 allocated file bytes.
The capture was admitted against 83,886,080 available bytes with a
10,485,760-byte reserve; 1,728,266,240 available bytes remained at its final
observation. This is physical capacity accounting for this finite task,
not a quota or a hermetic toolchain claim.

## History and scope

The earlier [light ready record](light-ready.json) is retained exactly as
published, including its then-pending archive and tool-post checks. This
complete package closes those two pending items. Source and restored
preflight records retain the earlier unavailable workspace and data-stage
unknown observation; restored copies do not make the lost scene intact.
No started or unknown candidate was replayed.

This campaign selected only `generic-qualified` and did not invoke
either inventory's `all` selector. It added no GCC, linker, native or guest
execution. The previously observed 47,950-return generic native result is
separate qualification and is not counted again. The pinned Linux generic C
contract remains nonzero-divisor saturation; no x86-64 asm overflow or
division-by-zero behavior is claimed. No primary-ten or other campaign
result is folded into this task.

The builder, primary ten-entry inventory, one-entry supplemental inventory,
Make module, HIA source, API and object identities are unchanged. The
[document relation](document-relations.json) records only precise actual
status updates. Full Linux acceptance remains HOLD.

See [summary.json](summary.json), [manifest.json](manifest.json) and
[READY.json](READY.json) for complete delivery identities. All text leaves
were actually created in Git and read back in full. The raw gzip was also
created; binary readback uses the complete canonical Base64 transport.
The raw TAR Git identity is calculated from decoded bytes, not claimed as
an independently created Git object.
