# Original VM-state fixed-stack failure

The first complete compile workflow for source `a9368107800c3e121e85e57e8bc1424ca9b986bd`, [run 49468801983](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49468801983), job `152283721876`, failed. Steps 1–9 passed; step10 failed at the complete linked-graph stack gate; step11 final same-HEAD success receipt was skipped. This original result remains FAIL.

The only failing export was `native_default_task_domain_vm_state_init`: native transitive C=20488, external return slot8, required `3 * (20488 + 8) + 4096 = 65584` bytes, exceeding the fixed65536 by48. The original failure listed64 reachable functions. Its numeric critical chain is retained verbatim in the manifest; no address-to-function mapping is invented without original symbol evidence.

The complete original API replies and169051-byte decoded job log are adjacent. The manifest binds their exact UTF-8 bytes and the original artifact metadata. Artifact16846148143 is18361848 bytes, SHA-256 `c6e29d89f89e910e239911895514df3e224ac518987303213324a8059d21db2b`. Preservation reported3490 partial output files totaling96533881 bytes. Partial files are not a complete qualification. The root reviewer did not download the outer ZIP again.

The later source fix extracts the original eleven shape instructions into a returning helper before the paging call, retaining the original predicate and all later blocks. Its own complete graph must be compiled and all eight exports measured again. No fixed capacity, factor, reserve, gate, compiler or comparison is relaxed. Until a new complete run passes, the new bound remains unmeasured and VM subject behavior unqualified. Full Linux acceptance remains HOLD.
