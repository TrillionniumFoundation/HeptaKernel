# Native adjusted resource snapshot host qualification

This adds an opt-in native qualification path for the existing fixed source and ABI. The original HIA source, numeric domain, author, oracle, provider sources, compiler locks, and stack capacity are preserved. A source or prepared-data report is not native execution evidence.

## Graph and admission

The native builder requires the pinned Core compiler and the independently qualified original disjoint compiler. It compiles each component twice under the original empty-PATH compilation procedure and retains raw attempt files. The graph has 3 objects, 8 ABI records, 5 exports, 3 external relocations, and 2656 bytes of ordinary `.hia.abi` metadata. Original complete object texts and metadata are authenticated before admission and again after linking; only declared call relocation slots may differ. The unchanged 24-object ordinary admission gate is executed and its raw inputs, outputs, workspace, compiler, object, and loaded text are rechecked.

Every exported entry is analyzed through its complete reachable native call graph. The reservation stays 65,536 bytes, with the original required bound `3 * (export_stack_bytes + 8) + 4096`. No export is dropped and the capacity or arithmetic instruction policy is not relaxed. The report distinguishes explicit trap sites and possible divide exception sites. This is a synchronous standalone stack proof; it does not prove a real syscall stack or absence of divide exceptions.

## Host observations

The original snapshot caller links freshly compiled complete CPU-time and resource-value provider objects. Its 8 source call sites comprise five private copies and the three ordered provider calls. All five exports remain in the graph, including resource merge even though the snapshot caller does not invoke it. The caller receives disjoint current (40 bytes), sample (96 bytes), and work (536 bytes) roots. The complete work region is compared against the original independent composition oracle, including the 168-byte public prefix and all 368 private scratch bytes. The campaign includes poisoned sample CPU fields, signed time projection, page/I/O boundaries, precise and stale CPU modes, 48 composed random cases, all reachable fixed-provider record refusals, shape refusals, and 8 histories with 96 transitions. No injected provider error is counted as an original-provider execution.

The deterministic campaign currently plans **209 subject entry calls**. Every allocation is kept live and disjoint through final readback, with 64 bytes of deterministic guard data on each side. Every call persists ATTEMPT, RETURN, RAW, and VERIFIED journal stages. Full current source bytes and critical ASTs, saved input copies, the complete loaded `.text`, function addresses, every root before and after, return values, counters, and the final state are checked. A partial execution keeps its last persisted counter prefix; missing or invalid counters are reported as unknown rather than assumed zero.

## Explicit stages

```sh
make check-task-rusage-adjusted-snapshot-source
make prepare-task-rusage-adjusted-snapshot
make build-task-rusage-adjusted-snapshot-native
make verify-task-rusage-adjusted-snapshot-native
make test-task-rusage-adjusted-snapshot
make verify-task-rusage-adjusted-snapshot-saved
```

Set `TASK_RUSAGE_ADJUSTED_SNAPSHOT_CORE_COMPILER` and `TASK_RUSAGE_ADJUSTED_SNAPSHOT_DISJOINT_COMPILER_DIR` to qualified producers. Each output must be fresh; the build and host tools refuse an existing output directory. The saved verifier rereads the original report, plan, input bytes, native object graph, stack bounds, full observations, four-stage journal, counters, allocation records, and final roots. It does not load the subject library or call any subject export and earns **zero additional native execution credit**. The original report retains the original invocation count.

## Limits

The host supplies coherent ordinary data. Real scheduler accounting, task/group identity, locking and lifetime authority, user-memory access, `getrusage`/`wait4` routing, asynchronous concurrency, protected-pointer faults, and full Linux acceptance remain outside this component claim. No production disk-init object or assembly boundary is changed by this qualification. Actual success requires the native and host reports from the exact frozen inputs; this document does not itself assert a completed run.
