# Request current-admission inlining — author review

This is a **source-only author self-review**. It is not an independent peer result or native qualification. The candidate changes request HIA, its ABI and component documentation. No Python, HIA author, compiler, native decoder, model, subject, provider or guest was executed, and no ref is moved.

## Exact change

The complete original config0/64 borrow, whole current-state-provider invocation and loan-end sequence now appears at the two original public current-admission sites. The existing full-u64 result branches are unchanged. Only the unreferenced private wrapper is removed. The source partition is 31 to 30 functions: 28 complete functions are byte-identical, two public bodies change, no function is added and one private wrapper is removed. The report contains the complete forward/inverse substitutions and identities.

The new HIA is 22,785 bytes, SHA256 `26fd1b1e19864d0262eddaaea506e634882ee8edc1236e4f98af7952f97cb3d9`, Git blob `6e75c9838e4d52a2dde771b49bc6e6db517b2d17`.

Preparation still checks shapes before current state. Validation still checks shapes, header and every input-snapshot byte before current state. Both execute the original state check once on each admitted path before policy or private writes. All policy, map, reply/status, owner equality, disposition, generation, private-effect and whole-validator-comparison functions remain unchanged.

## Real graph and fixed stack

The second state-check call site is explicit: caller relocations change from 2 to 3 and complete request relocations from 6 to 7. Five complete objects, sixteen ABI records, eleven exports and 5,280 metadata bytes remain required. Root must synchronize strict binding checks; this source candidate does not weaken or bypass them.

Root supplied the old measured critical chain and 688-byte helper reservation. The pinned compiler source adds 48 bytes for three new SSA names. Including the removed saved RBP and CALL return projects 656 bytes less on the **old deepest path only**. This is not a new maximum or PASS. Other paths can become deepest, and separately reviewed state-provider changes require explicit identity binding. The 65,536-byte budget, factor 3, reserve 4,096, external CALL 8 and all eleven complete-export proofs remain unchanged.

## Evidence and attribution

[report.json](report.json) binds all three original and all three new files, exact substitutions, thirty-function call graph, 77 source call signatures, 71 CFG edges and pinned compiler/overlay/checker sources. It distinguishes observed old results from conditional source projections. The ABI retains the previous reduction contract under a historical scope. Old failed revisions, bed2 static success and old-source host results keep their original identities.

Parent is `fe3f64cc127fb49acb3c44c65b00292d8ec4cca4`. Root owns source/model/builder synchronization, complete builds and publication. This candidate grants no physical ownership, zeroing, VM commit, syscall or full-runtime qualification.
