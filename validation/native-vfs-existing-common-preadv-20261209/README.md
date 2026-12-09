# Existing guest regressions after common positional-vector integration

All **22** original PC/Q35 cases passed: six production runs, fourteen detected wrong implementations, and two expected private-page refusals. These are fresh executions with the 20-object common bundle and the final common source-freezing helper. New preadv/pwritev guest execution is recorded separately.

| Campaign | VM executions | Production / detected / refused |
| --- | ---: | --- |
| write-user | 6 | 2 / 4 / 0 |
| unified replacement | 10 | 2 / 6 / 2 |
| existing readv/writev | 6 | 2 / 4 / 0 |

All twenty common production objects are byte-identical to the newly qualified host bundle. The write-user production has 23 linked view objects and its controls have 24. The existing vector production has 22 and its controls have 24. Replacement variants require at most 23. The original locked 24-object gate is unchanged; exact ABI/relocation counts are decoded from each retained native gate output in summary.json.

All 262 distinct source bindings agree across the three runs and were reread from the final checkout. The old vector guest driver, program, observer and Make fragment are unchanged; their counts were already derived from actual admission. The common driver only adds positional builder input paths to its frozen source enumeration.

The three archives retain 6758 complete original files (330565093 uncompressed bytes). Every member was reopened and rehashed. Each group preserves its full original report and raw CPU/route snapshots, objects, controls, sources and tool identities. Whole-Linux acceptance remains **HOLD**.
