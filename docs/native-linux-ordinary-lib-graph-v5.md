# Consolidated ordinary native Linux library graph v5

The v5 graph selects the exact earlier v4 sources plus the ordinary
hex_dump_to_buffer and two UNESCAPE_ANY header wrappers, and swaps
the old single-entry escape module for the qualified ABI-compatible
shared-core four-entry variant. The historical escape source and
v1-v4 manifests and reports remain intact; never select both escape
variants in one link.

The real linked ordinary image contains 26 native modules and 82
unique exports. All 53 typed PLT32 relocations match their providers,
and the final image contains zero relocations, undefined imports or
external dependencies. Duplicate compilation and linking are byte
identical and each omitted imported provider fails linkage. The full
historical C/reference/model corpora plus the new wrapper and one-line
hex formatting corpora are replayed through this same image:
2,934,455 native valid calls or sequence steps and 8,712,473 original
C comparisons. All selected prior result streams match exactly.
All 82 exports additionally receive ordinary boundary calls.

The common compiled wrong ctype provider changes actual results of
seven distinct consumer modules, including the new hex ASCII column
formatter; all other 25 native objects remain byte-identical.

The source coverage of the pinned string_helpers.c includes 34
definitions, 23 globals, 11 private helpers. Ten global ordinary
candidates and ten private semantic helpers are covered; the remaining
13 global functions and one static helper (including allocation,
kernel/user-pointer and unrelated paths) remain HOLD. All nine original
header inline profiles have ordinary native candidates and independent C
replay. This is the graph's historical selection, not a claim of full
production replacement or inclusion of subsequently qualified modules.

Replay:
```sh
python3 -B tests/linux_ordinary_lib_graph_v5.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

Zero original production symbols are replaced. Original C kernel
dispatch, architecture-level integration, timing/performance and whole
Linux acceptance remain HOLD.
