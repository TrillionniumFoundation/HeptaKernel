# Ordinary HIA library dependency build: source checkpoint

This change adds the already qualified Ethernet CRC component to the ordinary
library manifest with explicit CRC32 and bitrev providers. It prepares a
three-component object build; it does not add a native or guest campaign.

Selecting `ether-crc` resolves to `crc32,bitrev,ether-crc`, in that order.
The future build compiles each resolved source twice: at most six compiler
calls, producing the fixed 13,712 object bytes, 7,780 text bytes and 3,296
metadata bytes. The general product supports ten resolved components and
twenty compiler calls, while this request selects only the three-node closure.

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

## Evidence available now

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
- [Future exact requests](exact-execution-request.json): a fifty-three-case
  in-memory fixture followed by the selected three-component ordinary build.

The saved-object review is a data check. The candidate Python builder,
fifty-three-case fixture and local AST parser have not been executed.
The executor is offline; a fresh local task, current tool identities,
physical inventory and free-space admission have not been observed.
The source request does not claim those checks passed.

The first future fixture requires twelve expected acceptances and forty-one
expected rejections, with zero attempted subprocesses. Its first failure report
is retained. A genuine complete fixture PASS is required before the separately
admitted six-call build. Started or unknown invocations are never replayed.

Earlier five- and eight-component build records, the separately selected
hweight result, and unexecuted nine-revision checks retain their original
scopes. No old all-build or native campaign is repeated by this checkpoint.
Full Linux acceptance remains HOLD.
