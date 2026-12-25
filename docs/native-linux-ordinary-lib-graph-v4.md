# Consolidated ordinary Linux library graph, v4

v4 adds the ordinary string_get_size native formatter to the exact
historical v3 source selection. Its source-derived helper coverage
records 10 global ordinary candidates (13 global HOLD), 10 covered
private helper semantics, one static HOLD, and four header profiles.
This is the historical v4 selection, not an assertion that subsequently
added independent modules have been selected here.

One real linked native object now contains 24 modules, 76 exports
and 47 typed PLT32 relocations, all resolved with zero remaining
relocations, unresolved imports or external dependencies. Repeated
compilation/linking is byte identical. Missing providers fail link.
The same compiled bad common ctype provider still changes actual
consumers across six modules while all 23 other objects stay identical.

The complete earlier v3 result streams and additional string_get_size
corpus reproduce in the same linked image: 2,525,361 valid native
calls or sequence steps; 7,360,731 original C comparisons. All 76
exports receive real boundary calls. The separate original formatter
report, earlier historical v1-v3 sources, manifests and proof streams
remain unchanged.

Replay:
```sh
python3 -B tests/linux_ordinary_lib_graph_v4.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

Zero production kernel symbols replaced. Production dispatch,
uncovered architecture-specific paths and complete Linux are HOLD.
