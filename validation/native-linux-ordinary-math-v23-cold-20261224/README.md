# Preferred ordinary v23 source-only cold reconstruction

The final v22 library and source-only cold evidence remain immutable at
their original commits; the independently executed mixed-lane 312-entry
proof remains explicitly a v22 result. This preferred v23 ordinary
library is a separate exact candidate, not silent substitution.

Compare fixed v22 commit 0c7ef2f340ec8437a763d118ea18b0c9e75742b1
(tree b611a2975a0b6fdb6cee36dc754d5af0903c8443) with v23 commit
b2f26a22441890923e747e3dda14582a45f85f61
(tree e71868f68ce3f35c45bdefa245e2262cf2e84b52).
All 91 selected v22 Git source blobs remain unchanged in v23 tree.
Of the 92 selected source/object rows, 90 are exactly unchanged,
and two 64-bit ordinary polynomial alternatives differ. The complete
catalog records differ only for those two exports; 221 signatures,
including effects and C declarations, are unchanged. Typed edges
remain217, one edge has only the alternate caller source path changed;
actual relocations 508→507. Header SHA unchanged. Two per-entry raw
stack bounds 4080→3984, all other219 identical, overall maximum4080.
The specific cost improvement versus v22 was independently timed;
direct v23 versus v15 still shows a cost deficit. No kernel replacement.

Exact selected source-only cold materialization and build:
```
python validation/native-linux-ordinary-math-v23-cold-20261224/materialize.py \
  --checkout . --external-source /path/to/exact-bit-scan.hepta --out /path/new-sources
python validation/native-linux-ordinary-math-v23-cold-20261224/build.py \
  --source-dir /path/new-sources \
  --external-source /path/new-sources/external/pr434/src/linux_bit_scan_v1.hepta \
  --compiler /path/to/exact-ordinary-compiler --out /path/new-pack
```
Exact compiler and external provider pins identical to v22. New lock
blob 952fe3b41e474d7c61f62cdc743bd88a80e51f42. Actual read of 91
selected Git blobs directly by ID plus original exact external file,
then two clean native object builds from these source files. Both
actual 92-object libraries and reverse links, regenerated catalog and
C header byte-identical to v23 result; no prebuilt pack/object input.
All six preflight refusal controls preserve no outputs/old sentinel.

Original conservative analysis directly from selected sources and
immutable original receipt data, both actual link orders, all221
bounds identical per-order max4080=>16360. Forward exactly matches
v23 historical static receipt. Both library orders actual GCC
O0/O2/UBSan external consumer each references all221 numerical entries
and executes 291 positive calls (1746 total), wrong expected exit1
per order. Forward C receipt exact prior. No actual full mixed-lane
312 v23 execution is claimed by this source-only result.

Ordinary supplied numeric mathematical values and copied caller data
only; not kernel native target, kernel stack or production.
