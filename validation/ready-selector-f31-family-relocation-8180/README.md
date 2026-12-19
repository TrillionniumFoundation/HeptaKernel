# Six fixed f31/helper layouts

The first new data observation completed with original terminal `fadc02`, exit 0, and empty stderr. It checks the finite premises of the [two-slice relocation argument](relocation-argument.md), using the complete original f31 result and six archived compiler-output pairs as data.

Every selected module supplies the same complete HIA f31/f38/f39 source bodies. For each object the method checks 659 existing instruction records over 3,997 bytes: the complete 331-instruction caller and the complete 328-instruction helper pair. It checks all relative branches and both typed CALLs against actual bytes. The caller continuation remains 57743; the nested continuation and all helper control targets move by that module's helper delta. Explicit data accesses do not use the instruction pointer or read return-control words as ordinary data.

The complete [premise report](relocation-premises.json) is 78,243 bytes, blob `751894d629fcc7834759ae0f48aab6ca1ac2513a`. All 17 whole inputs and the method passed complete postreads. The original streams and terminal are retained in [original-execution.json](original-execution.json). Source review caught the stdout field name and missing ADD/RDX forms before any method invocation; the final RDX rule admits only the six exact 64-bit result-store rows.

The written argument derives a conditional transfer of the fixed f31 refinement to the six exact caller/helper slices. It is a separate induction over the admitted instruction forms; this data checker does not mechanically prove the meta-theorem or execute machine semantics. Full u64 helper results, actual post-call loads, volatile register/flag forgetting, the complete [-3792,16) activation, normal accesses, physical nonaliasing, valid returns, disabled CET and no asynchronous interference remain explicit.

Only these exact fixed slices are covered. Runtime entry, surrounding functions, atomic/IRQ/concurrency effects, general compiler correctness and all 17 whole-system completion gates remain open. No old proof, decoder, byte-reader, compiler, emulator, target or guest was run.
