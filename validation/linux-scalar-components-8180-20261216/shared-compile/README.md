# Shared original-source scalar compilation

This change extracts the previously qualified data-limit compile checker into one fixed shared implementation and two frozen component wrappers. The original source, ABI, proof, author, documentation and compiler-lock bytes remain unchanged. The new mmap wrapper binds the complete original `linux_mmap_hint.hepta` source; it does not alter that source before compilation.

The shared implementation retains the closed one-export ELF layout, full 352-byte metadata comparison, two identical empty-PATH compilations, static linker byte binding, complete input and artifact rereads, and failed-receipt cleanup. Component configuration supplies frozen source identities, one export, u64 arity and source counts. It cannot select commands, compiler profiles, callbacks or bypass flags. The source closure is now 13 files, including the shared module.

Static extraction review preserves 11 original function ASTs exactly. Five component functions specialize back to the previous data implementation, with additional exact type and source-path checks. The wrapper exposes the original CLI and CI readback interface. A second reviewer and root independently reviewed the frozen shared source.

Fresh local compile-only results:

| Component | Original object | Complete text | Original object SHA256 |
| --- | ---: | ---: | --- |
| Linux data rlimit | 1,712 B | 602 B | `5b9937ad57aa999d222c16eaa8e17d08c7c95c61824e4fe8843551bb11d67539` |
| Linux nonfixed mmap hint | 1,696 B | 586 B | `d9b192f77e61e49e33350f7d5a913a7738033534ba4ee18c3b56eded4102df97` |

Each local result records two completed compiler invocations, 13 source inputs and 50 retained artifacts. Every linked text and ABI byte equals the original object. The data object retains the exact identity from the prior source-bound CI. These are local build receipts; the separate workflows must still bind the new shared checker to a clean committed source in CI.

Both new campaigns have zero subject entries, native prelink entries, library loads, privileged executions and guest executions. Source-level numeric arguments, original-source emission, static byte binding and later machine semantic proofs are separate scopes. Neither scalar is activated in a runtime route. Nonzero mmap hint selection, process/global-value custody, VMA search and physical mapping remain open.
