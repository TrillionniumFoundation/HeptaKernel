# Consolidated ordinary Linux library graph, v3

v3 retains the previously qualified v2 graph and adds its five ordinary
bounded string helper modules (trim/compare/replace, pad/case/termination,
unescape, escape, match). The v1 and v2 manifests, source selections and
reports are retained without changes. The manifest pins each selected
source and native object and records each actual typed import.

The complete selected graph has 23 modules and 75 exports, with 47
actual PLT32 call relocations and zero final relocations, unresolved
symbols or external dependencies. Compilation and linking are repeated
byte-identically. Removing imported providers fails linkage; one separately
compiled bad ctype provider (22 other objects unchanged) affects real
consumers across six modules, including skip/trim, lower and escape, not
just isolated ctype outputs.

Through this one linked image the full historical ordinary string,
hex/UUID, BCD, ctype and five helper corpora reproduce every old result
stream: 2,483,223 native calls or sequence steps and 7,276,455 original
C comparisons. All 75 exports also have an actual boundary observation.

The source-derived helper coverage manifest describes this historical
v3 selection: 34 definitions, 23 global symbols and 11 static helpers;
9 global ordinary candidates, 10 private helper semantics, and 4 header
inline profiles. 14 global functions and one private helper remain HOLD
in this selection. It is not a count of all Linux source symbols.

Replay:
```sh
python3 -B tests/linux_ordinary_lib_graph_v3.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

Original production kernel dispatch, kernel allocation/user-pointer and
logging paths, architecture overrides, unrelated Linux components and
complete Linux acceptance are HOLD. Zero original production symbols
are replaced. Ordinary bounded caller contracts remain unchanged.
