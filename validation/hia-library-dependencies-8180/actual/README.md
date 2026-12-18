# Ordinary dependency build: actual result

The complete 53-case dependency fixture passed, followed by one selected
ordinary build of `ether-crc`. Dependency resolution produced
`crc32,bitrev,ether-crc`, in that order. Each source was compiled twice:
six compiler processes exited 0, all six stderr streams were empty, and both
complete stdout copies for each component equal its original qualified object.

This record contains the actual outputs of the admitted requests. No builder,
fixture, earlier component campaign or unknown invocation was replayed while
collecting it. The ten-component `all` build was not executed. There was no
linker, GCC, native or guest invocation in this selected build or its custody
collection. Existing component native results retain their separate scope.
Full Linux acceptance remains HOLD.

## Observed results

| Component | Object bytes | Text bytes | Metadata bytes | Exports | Imports | PLT32 records |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CRC32 | 6,560 | 4,735 | 992 | 3 | 0 | 0 |
| Bitrev | 4,456 | 2,625 | 992 | 3 | 0 | 0 |
| Ethernet CRC | 2,696 | 420 | 1,312 | 2 | 2 | 3 |
| Total | 13,712 | 7,780 | 3,296 | 8 | 2 | 3 |

The [full fixture report](fixture-report.json) records 12 expected acceptances
and 41 expected rejections, with zero attempted `Popen` calls and zero real
subprocesses. All 53 case names and expected outcomes match the frozen fixture
plan. These are in-memory checks of manifest validation, dependency resolution
and canonical saved-object rejection/acceptance paths.

The [full ordinary build report](report.json) records the requested root,
resolved order, six real process identifiers and terminal results, exact input
identities, complete stream identities, object metadata and relocations.
The original compiler, direct-child process boundary and per-child resource
limits are unchanged. The report does not claim an outer supervisor, descendant
ownership or a hermetic host SDK.

The [original ROOT receipt](original-execution.json) preserves admission
`3d9ee6`, fixture `a6b934` and selected Make `cd7057`, all with exit 0.
The [restored preflight report](restored-preflight-report.json) records fresh
source copies and tool identities after the earlier temporary task roots were
lost. These restored source copies are not evidence that an old execution
scene survived.

## Complete archive and post-execution custody

The [canonical Base64 transport](originals.tar.gz.b64) decodes to a 251,597-byte
gzip file and then a 1,228,800-byte USTAR archive. All 56 archive members were
checked: 45 regular files and 11 directories. The archive preserves the exact
file bytes and permission modes, including all original 23 inputs, 22 new task
files, three retained stdin copies, twelve complete stream files, three output
objects, the staged compiler, manifest and both actual reports.

The source task root mode is recorded separately. The archive encodes each
member's original modification time in integer seconds; full observed time
values remain in the inventories. UID/GID zero and empty owner names are
deterministic transport fields, not a statement about original ownership.
The sibling capture directory and its self-describing reports are outside the
45-file source archive and are delivered separately here. The original ROOT
receipt is also preserved separately rather than being counted as an original
task file.

The [custody report](custody-report.json) contains complete before/after file
inventories and five primary-tool checks. Python, Make, Bash, Make's resolved
shell and the original compiler all retain their preflight bytes and modes.
The original task files also retain their complete physical identities during
capture. The [capture terminal](capture-original-execution.json) records the
single successful data-only capture, `f23c15`, exit 0. Its
[frozen method](seal_originals_once.py) and
[exact request](capture-request.json) are included, as are all
[complete transport-reader requests and original returns](capture-reader-records.json).

The source task occupies 1,265,664 allocated bytes. Its sibling capture contains
13 regular files occupying 2,265,088 allocated bytes. The conservative capture
admission retained the original 121,999,360-byte capacity requirement with a
10 MiB reserve; 2,548,391,936 bytes were still available after the complete
capture. These are observations of that host, not a disk quota or a promise
that another host has the same capacity.

The [independent saved-archive data review](archive-data-review.json), using
the [frozen JavaScript method](verify_saved_archive.js) and the existing
[byte helper](../data_bytes.js), decoded the complete transport, verified all
USTAR headers and padding, compared every member's bytes and modes, joined all
23 old inputs to the preflight inventory, and checked all three objects against
the complete original object payloads. It also joined all six stdout/stderr
pairs and retained stdin copies to the actual reports and verified the five
tool identities. This review executes data checks only.

## Frozen source and delivery history

The product builder, ten-component manifest, Make module and all HIA sources
are unchanged from the [source checkpoint](../ready.json). The manifest's
source-stage future-scope description remains part of that frozen record; the
present actual reports supply the later observation.

The [light checkpoint](light-ready.json) was saved before the complete archive
and five-tool post checks were finished. Its pending fields describe that
earlier partial capture and are retained as history. The final
[delivery manifest](manifest.json), [summary](summary.json) and
[ready record](ready.json) bind the complete result.

The build document changes only its dependency status paragraph. The
[complete forward/inverse document relation](document-relations.json)
preserves every earlier five-, eight- and selected-hweight build paragraph,
all native records and the unexecuted nine-revision checks. The dependency
README now points to this actual result. No old failure, unknown observation
or full Linux acceptance obligation is converted into a success by this record.
