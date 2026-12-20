# Native CPU-time values host qualification

This adds an opt-in native qualification path for the existing fixed source and ABI. The original HIA source, numeric domain, author, oracle, provider sources, compiler locks, and stack capacity are preserved. A source or prepared-data report is not native execution evidence.

## Graph and admission

The native builder requires the pinned Core compiler and the independently qualified original disjoint compiler. It compiles each component twice under the original empty-PATH compilation procedure and retains raw attempt files. The graph has 1 objects, 1 ABI records, 1 exports, 0 external relocations, and 352 bytes of ordinary `.hia.abi` metadata. Original complete object texts and metadata are authenticated before admission and again after linking; only declared call relocation slots may differ. The unchanged 24-object ordinary admission gate is executed and its raw inputs, outputs, workspace, compiler, object, and loaded text are rechecked.

Every exported entry is analyzed through its complete reachable native call graph. The reservation stays 65,536 bytes, with the original required bound `3 * (export_stack_bytes + 8) + 4096`. No export is dropped and the capacity or arithmetic instruction policy is not relaxed. The report distinguishes explicit trap sites and possible divide exception sites. This is a synchronous standalone stack proof; it does not prove a real syscall stack or absence of divide exceptions.

## Host observations

The caller owns disjoint current (40 bytes), previous (24 bytes), and output (16 bytes) roots. Current stays unchanged; previous is mutable only on the update path. The campaign includes precise mode, stale runtime retention, both monotonic clamps, zero-counter branches, 90 boundary quotient cases, 64 random wide-product cases, full-width version and mode refusals, exact shape refusals, and 8 histories with 128 transitions. The expectation uses the original independent Python oracle with arbitrary-precision multiplication and division; it does not use the HIA recurrence as its answer. Zero-length shape controls still use live allocated ordinary memory with both guards, and do not supply invalid pointers.

The deterministic campaign currently plans **323 subject entry calls**. Every allocation is kept live and disjoint through final readback, with 64 bytes of deterministic guard data on each side. Every call persists ATTEMPT, RETURN, RAW, and VERIFIED journal stages. Full current source bytes and critical ASTs, saved input copies, the complete loaded `.text`, function addresses, every root before and after, return values, counters, and the final state are checked. A partial execution keeps its last persisted counter prefix; missing or invalid counters are reported as unknown rather than assumed zero.

## Explicit stages

```sh
make check-task-cputime-values-source
make prepare-task-cputime-values
make build-task-cputime-values-native
make verify-task-cputime-values-native
make test-task-cputime-values
make verify-task-cputime-values-saved
```

Set `TASK_CPUTIME_VALUES_CORE_COMPILER` and `TASK_CPUTIME_VALUES_DISJOINT_COMPILER_DIR` to qualified producers. Each output must be fresh; the build and host tools refuse an existing output directory. The saved verifier rereads the original report, plan, input bytes, native object graph, stack bounds, full observations, four-stage journal, counters, allocation records, and final roots. It does not load the subject library or call any subject export and earns **zero additional native execution credit**. The original report retains the original invocation count.

## Limits

The host supplies coherent ordinary data. Real scheduler accounting, task/group identity, locking and lifetime authority, user-memory access, `getrusage`/`wait4` routing, asynchronous concurrency, protected-pointer faults, and full Linux acceptance remain outside this component claim. No production disk-init object or assembly boundary is changed by this qualification. Actual success requires the native and host reports from the exact frozen inputs; this document does not itself assert a completed run.
