# Current retirement source and workflow evidence

This directory preserves complete local results for the explicit current
retirement source boundary, the composed selected102 storage proof, and the
main workflow definition. It contains no new HIA compiler, native subject,
or guest execution evidence.

## Actual executions and source commits

| Check | Source commit | Actual result |
| --- | --- | --- |
| Current retirement source readback | `1408674474276da9ec458c55d24d1505f2d45da3` | PASS, exit 0, 2.214 s |
| Independently saved source verification | Same | PASS, exit 0, 1.641 s |
| Four-object selected102 layout | `902ebd3cde351bed6cbb635849491fdb41e2789b` | PASS, exit 0, 16.642 s |
| Saved layout verification | Same | PASS, exit 0, 9.888 s |
| Owner-v2 source binding, frozen host model, and source census | Same | PASS; native 218 sources, host 246 sources |
| Historical/current workflow route execution | Same | Both declared pairs select correctly; undeclared pair rejects |
| Main workflow definition and unchanged runner step comparison | `1408674474276da9ec458c55d24d1505f2d45da3` | PASS; workflow itself not executed locally |
| Mapping source binding and frozen model preflight | `1f9763af127e6b91c940e535e3e908b346d5b2f9` | PASS; original ABI identity retained |

The source guard checks the original 250-input retirement/owner union. Of
those inputs, 248 are unchanged and exactly two have declared successors:
the default boot and the versioned mapping binder. It checks all 175 imported
blobs, making 398 distinct original paths in total. Both changed original
inputs are recovered and verified from fixed original main commit
`57c37b9d38edb8dc0ff7a35ecb11ddc1320dc055`. Seven stale mapping dependency
files are restored to their original identities.

The owner-v2 preflight has no host source outside that original 250-input
union. The four original union paths absent from its 246-source host closure
belong to the standalone-owner qualification. Counts were not relaxed. The
new main workflow retains the original runner, both fixed upstream toolchain
commits, and every original producer/host step; its required 44 object
compiles, eight native gates, and 18,849 subject calls are not claimed as
having executed in this local check.

The layout result contains four actual relocatable objects and their complete
source/object reports. Its saved replay reuses those objects and performs no
new assembler calls. It preserves the explicit 107-byte request-copy
exception and does not claim complete data equality across the whole chain.

## Complete retained files

`complete-source-and-layout-evidence.tar.gz` contains all files from the
source, layout, mapping preflight, owner-v2 preflight, and workflow preflight
directories. `manifest.json` lists every member's byte length and SHA-256,
the archive identity, actual execution scope, and exact source commit for
each check. Every archived member was reread and byte-compared to its
original local file after writing the archive. Absolute paths inside reports
remain unchanged, preserving their original execution context.

The archive also retains the initial source-guard failure: the original
import manifest contains size and Git blob identity, not a SHA-256 field.
Commit `902ebd3cde351bed6cbb635849491fdb41e2789b` fixes the reader without
modifying the historical manifest. Both subsequent source/saved runs pass.
The first local workflow harness's unnamed-step lookup error is preserved;
the corrected harness passes with unchanged product workflow bytes.

These reports are bound to the listed local source commits. They must not be
relabeled to another merge or publication commit. The combined native graph,
runtime build, and guest qualification remain separate gates.
`runtime_qualified` is false and full Linux acceptance is `HOLD`.
