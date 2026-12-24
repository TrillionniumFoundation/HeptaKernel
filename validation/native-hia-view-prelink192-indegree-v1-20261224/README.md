# Neutral prelink192: independent incrementally maintained indegree

This is a new opt-in ordinary neutral metadata candidate, not a change to the original 16/24/32/64/192 gates. At the exact previous 192 source only function f16 (topology) is replaced; all other source bytes, parsing, symbol resolution, rejection precedence, dimensions and limits are preserved. The source generator emits the new f16, then asserts untouched prefix/suffix. Temporary u8 counts occupy only 192 bytes of the formerly unused [110592,111000) gap, and the existing scratch layout is restored on both normal and cycle return. No input object is linked or executed; this is not a production loader or kernel.

## Cost attribution

The original f15 resolver makes R² inner record visits on successful metadata (R records), including R×E name comparisons for E exported records. Dense 1024 exports thus perform 1,048,576 pair/name visits even with no dependency edges. This unchanged resolver is a major scaling constraint: previous dense 192-object/1024-record latency was approximately one second, although topology itself has only N² matrix reads without dependencies.

Original f16 makes a full N-entry dependency-row scan for every unfinished visit. An index-forward N-node chain completes in one ascending pass: N² matrix reads. The reverse chain completes one node per ascending pass: N(N+1)/2 unfinished visits, N²(N+1)/2 dependency reads. At N=192, these are 36,864 versus 3,557,376 reads. The prior observed reverse/forward difference (511.5ms versus 113.6ms) matches this structural asymmetry; counts are not profiler-measured exclusive CPU time. The new scheme performs N² initial matrix reads and at most N² column-update reads, while ascending pass flag/count inspections remain bounded by N². It has overhead when previous topology already completed in one pass. This does not optimize f15 or promise uniform total speedup.

## Exact ordering argument

Initialize count[i] as sum of matrix[i,j] for every j. After every emitted vertex, subtract its dependency-matrix column from all counts. Inductively count[i] is the number of currently unfinished prerequisites, so a not-yet-finished vertex is ready exactly when its count equals zero. The original and replacement both scan ascending indices, immediately mark and append each ready vertex, then keep scanning; this is not a heap-based ordering substitution. By induction each emitted vertex and each end-of-pass changed/no-changed result is identical. A cycle therefore leaves the exact same emitted partial order and finished flags, then returns original error 11. Counts fit u8 even with 192 simultaneous prerequisites (including a self edge); each decrement corresponds to one previously unprocessed matrix edge, so cannot underflow. Zeroing the temporary gap on success and cycle preserves the entire original observable workspace. Prior pre-topology errors do not invoke f16 at all. Independent bounded model replay exhausts all 66,066 directed matrices through four vertices including self edges and cycles; that mathematical model count is not a native execution count.

## Actual validation

Two byte-identical cold machine builds, 35 original fixed 192-profile cases per build (20 positive, 15 refusals) including cycle, type/effect, duplicate, unresolved, record/object capacity, malformed ELF/ABI/relocations/opcode and exact original start/end guards. Input, output and full scratch SHA-256 match the original acceptance receipt for every call, including cycle. Both builds repeat original 19 inaccessible/no-touch controls and 4 original actual guarded stack cases. The same 131072-byte protected user thread, 4096-byte caller reserve and two guard faults per real stack case pass. Independent static machine analysis keeps raw 35896 and old 3×+4096 bound 111808 bytes; this is not Linux kernel stack qualification. The new locked opt-in wrapper additionally replays original forward192 and late-cycle with exact prior whole outputs.

The benchmark consists of four counterbalanced old/new blocks (same process, two independent candidate cold builds) of nine prior exact neutral inputs, 72 actual timed calls. Native-call wall median in ms:

| Case | Original192 | Indegree192 |
|---|---:|---:|
| 32 forward | 4.183 | 4.100 |
| 32 reverse | 6.312 | 4.763 |
| 64 forward | 13.350 | 13.328 |
| 64 reverse | 29.052 | 13.108 |
| 128 forward | 50.210 | 46.133 |
| 128 reverse | 178.394 | 50.326 |
| 192 forward | 116.628 | 132.999 |
| 192 reverse | 521.741 | 109.007 |
| 192 dense / 1024 records | 972.227 | 1085.072 |

Reverse192 improves 4.79× in these observations (the original matrix scan drops to 73,728 reads); reverse128 improves 3.54×. Forward192 and dense1024 regress. Shared-host variance includes substantial outliers in smaller cases, retained in raw observations. No global performance guarantee or automatic selection; retain both exact profiles. Earlier prelink192 protected timing and proof remain independent. The 192-object/1024-record and 16MiB/1MiB bounds, workspace/output sizes, and original acceptance scope do not change. No prior giant or other unapproved object set was read or admitted.

`author.py` reconstructs the exact source, `run.py WORKSPACE OUTPUT` replays the fixed prior neutral archive and compares both cold candidates, `reconstruct.py` reconstructs the byte-exact split receipt. The standalone ordinary gate is `tools/hia_view_prelink192_indegree.py` plus its separate lock. Static machine stack decode used only the new/old neutral gates; an initial read-only environment attempt could not create its temporary directory, and the actual authorized local replay succeeded. The report `static-stack.json` records those actual identical stack bounds; `locked-entry.json` records the independent locked wrapper replay.
