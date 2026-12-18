# preadv2 stack lowering

This inactive source reduces the retained original-20 frames on the actual failing VM-frame stack path. It retains the original disjoint profile, exported signature, four imported signatures, buffer extents and external call counts. Original inputs and the 65,536-byte stack policy are unchanged.

## Phase separation

The public entry first calls a read-only shape/number helper. Syscalls 327 and 328 map to operation 0 and 1; malformed shapes and unsupported numbers retain the original u32 errors. The offset read and signed-validity check stay in the public root and run once before the original guard. There is no added request re-read.

A second helper performs the original header write, admission, total check and flag validation. A third performs the second header write, plan, amount read and bounds check. Each helper returns before subsequent provider calls. State and descriptor scalars remain in the public orchestration, rather than being threaded through cold phase blocks.

The two latter helpers return either a zero-extended original u32 terminal code or a private bit-63 tag. Flag payloads are the original masked u32 value; amount payloads are proved to be 1..4096 by the original checks. The domains are disjoint. Clearing the tag returns the same scalar, and no tag is returned to the public caller. Empty total or amount still returns zero at exactly the original point.

## Commit frame removal

The original pvec2_commit wrapper is private and had one caller. Its complete phase-write and constant-loan sequence is moved into that caller's commit block, with explicit identifier renaming. The now-unused wrapper is removed. The original pvec2_commit_exact function remains byte-identical.

This boundary matters for the fixed compiler. The disjoint profile proves sibling disjointness only for literal usize offsets and sizes with the same direct parent. It does not infer the range of a scalar amount from an earlier branch. Therefore the candidate keeps the original arena transaction [4192,12600), flat capacity [25096,29192), and separate state [0,8992) loans. Only the unchanged exact helper borrows the dynamic prefix from its own flat parameter. The candidate neither introduces a dynamic sibling loan nor changes the compiler.

The phase-2 write, loan acquisition, provider call and reverse loan-end sequence are preserved. All loans end before the original commit-result comparison and branch. No new scratch memory or mutable transport is added.

## Complete relation

Three whole-source contexts reconstruct the candidate and reverse exactly to the 38,103-byte baseline. Twenty-three original function bodies are unchanged. One private wrapper is removed and three private helpers are added, yielding 27 functions. The original six imported-call occurrences remain exact: one vfs_exec_io_syscalls, two open_owner_rwf, two iovec_io, and one ram_file_positional.

All original errors, failure-side writes, ignored header returns, RAM and verification behavior, commit equality check and read-operation scatter order are retained. The proof assumes the original synchronous borrowed-view contract; it introduces no runtime alias check and does not expand the admitted caller domain.

## Advisory cost and qualification

Under the conditional 600 + 16 times typed-SSA-name model matching the old measured frames, the public root changes from 3,400 to 2,664 bytes. Removing the 856-byte outer commit frame and its return address saves 1,600 bytes on that exact old commit chain, including the public-root reduction. The unchanged exact helper still has 712 bytes of measured old own debt. With old providers, the prepare path can overtake the commit path; the other modules' new call graphs can move the maximum again.

All new actual object and complete stack results remain null. No compiler, linker, native code or original Analyzer was run. ROOT must review the complete revised graph and obtain actual original-compiler objects before repeating the unchanged thirteen-root acceptance.
