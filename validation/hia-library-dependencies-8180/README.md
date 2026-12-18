# Ordinary HIA library dependency build: source and actual records

This change adds the already qualified Ethernet CRC component to the ordinary
library manifest with explicit CRC32 and bitrev providers. The selected
three-component object build has now passed its complete fixture and six
compiler invocations. The [actual record](actual/README.md) preserves the
original terminal results, full reports, objects, streams and archive.

Selecting `ether-crc` resolved to `crc32,bitrev,ether-crc`, in that order.
Each resolved source was compiled twice, producing the fixed 13,712 object
bytes, 7,780 text bytes and 3,296 metadata bytes. The general product still
supports ten resolved components and twenty compiler calls. This observed
request selected only the three-node closure and executed no linker, GCC,
native or guest; no ten-component all-build was run.

## Source and compatibility

Version 1 manifests retain zero imports. Version 2 adds explicit providers,
typed imports and fixed relocation records. The nine old component rows,
including their source/API/object/text/metadata pins and evidence, are exact.
The existing compiler, Make module, direct-child invocation, limits and
first-failure retention remain unchanged.

Whole-manifest checks reject missing providers, duplicate global exports,
signature mismatches and cycles before any compiler starts. Signature matching
uses name, parameters, result, effects and contract. A consumer import's call
count is checked against its own relocations; provider export counts remain
zero. Shared providers are deduplicated; repeated explicit roots are rejected.
The final closure, after resolution, must fit the component bound.

Canonical ELF checking now compares every relocation byte. Ethernet CRC has
three PLT32 CALL records at offsets 100, 126 and 262, symbol indices 4, 5 and 4,
and addend -4. E8 opcodes, four zero displacement bytes, in-bounds disjoint
patch intervals and per-import totals 2/1 are checked independently.

## Frozen source evidence

- [Complete source relations](source-relation.json): fourteen builder contexts,
  six build-document contexts and exact inverse reconstruction of all nine
  original manifest rows.
- [Author source review](source-review.json): boundaries, preserved functions
  and all fifty-three planned pure-data cases.
- [Saved-object data review](saved-data-review.json): independent JavaScript
  reconstruction of all typed metadata and the three original relocations.
  Its [method](review_saved_data.js) uses the unchanged
  [byte helper](data_bytes.js) and [three original objects](fixture-objects.json).
- [Source inputs](source-inputs.json): seventeen required source/fixture files,
  including all ten HIA sources required by manifest path validation.
- [Frozen exact requests](exact-execution-request.json): a fifty-three-case
  in-memory fixture followed by the selected three-component ordinary build.

The saved-object review remains a source-stage data check. At that frozen
checkpoint, the candidate builder, fixture and local AST parser had not been
executed, and the executor was offline. The subsequent
[restored preflight](actual/restored-preflight-report.json) recorded fresh source
copies, current tools, static AST checks and physical capacity; it did not
claim the lost earlier temporary scene was restored intact.

The separately admitted fixture then passed all 53 cases: twelve expected
acceptances and forty-one expected rejections, with zero attempted
subprocesses. The selected ordinary build completed exactly six HIA compiler
calls after that PASS. Both complete stdout copies for each component equal
its original qualified object; all six stderr streams are empty. The
[actual archive and custody record](actual/README.md) retains all 45 task
files and eleven directories, all original 23 inputs unchanged, and five
complete primary-tool identity checks. Started or unknown invocations and
earlier campaigns were not replayed.

Earlier five- and eight-component build records, the separately selected
hweight result, and unexecuted nine-revision checks retain their original
scopes. No old all-build or native campaign is repeated by this checkpoint.
Full Linux acceptance remains HOLD.
