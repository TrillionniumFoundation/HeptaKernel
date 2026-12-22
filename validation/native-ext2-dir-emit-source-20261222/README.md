# HIA ext2 directory coordinator: compiled source checkpoint

The source joins the three directory components through three declared native imports. The single export uses the existing disjoint-view compiler, an exclusive 1,312,896-byte context and separate output.

Two actual compilations of final source SHA-256 `07954e852ac56d9d86a7c5fadd9908d2a01f3b5a716a5629bb8942de74222e0c` produced identical 13,352-byte ELF objects, with one export, three imports and three declared call relocations.

This checkpoint has **zero kernel component calls, zero native prelink admissions and zero guest executions**. Host single-call and guest qualification are recorded separately. No syscall coverage or whole-system gate is promoted here.

Raw evidence preserves two refused first-candidate compilations, one build of the original compiler ELF diagnostic entry, and one actual diagnostic compiler-function call. Error 18 identified a branch to the function entry; the final source uses a separate scan block. These are separate from the two final-source compiler calls.

All 46 archive members were reread, including complete source files, the retained qualified compiler, both final objects and diagnostic outputs. The manifest identifies every byte and mode. Original compiler and profile locks are unchanged.

