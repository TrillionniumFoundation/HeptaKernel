# Broad `open_owner` stack lowering — source package

The candidate preserves the complete public phase and operation domain of the retained original15 owner. It replaces the large public dispatch frame with a sequence of private guarded cases, moves seek validation out of its arithmetic tail, incorporates the existing-record prefix into its active case, and returns from I/O header preparation before invoking the original work copy. Four byte-reading/writing wrappers use the exact original eight-byte loops directly.

The original `src/vfs_open_owner.hepta` is unchanged. The candidate is `src/vfs_open_owner_stack_lowered.hepta.in` (31bfb03b76201ea5494ed4dff2e36c77475a418d); its only original declaration transform is `src/vfs_open_owner_stack_lowered_views.hepta.in` (2343fe7bca9feda5e0f815b806a728534808d119). The existing strict builder consumes the latter with the unchanged views58c compiler.

## Semantics and interfaces

The public entry is still `open_owner(readbuf, mutbuf, mutbuf) -> u32`, with read/write/trap effects and the same six SysV integer words. There are no imports or new public exports. All original phase0..6 operations remain: metadata preparation/publication, sequential and positional I/O, seek, truncate, replacement and open-truncate. Unknown values and malformed lengths preserve their old error precedence, including short-reply precedence for otherwise invalid metadata phases.

Mode and metadata-operation kind are separate private values. Each inactive case checks only scalars and returns its incoming status unchanged; it does not inspect any buffer metadata or content. Exactly one operation can activate. The final phase1 validator and publisher remain the complete original code.

The I/O handoff uses the original reply words r40 for the OFD object and r56 for its inode. It never substitutes the generation words r32/r48. Header failures and lifecycle op1/2 do not copy work. Successful work preserves all stores and their order: words96/104/112, then4096 ascending bytes, then the original positional adjustment.

All changes retain the original stable, accessible, disjoint borrowed-view transport premise. A wrapper is not a runtime alias detector. The proof does not add concurrent mutation, MMIO, general ownership or whole-Linux claims.

## Verification completed

Six complete context patches reverse the candidate to all174279 original bytes. Fifty-seven old function definitions are exact; twenty private functions are added. The full text witnesses include all eleven copied algorithm bodies, admission and publication blocks, seek/lifecycle tails and the renamed existing-prefix blocks.

Author-written ordinary-data checks completed with89250 admission/read-order cases,896 status-composition cases,169 read-address and221 write-address algebra cases,576 full4216-byte reply/write-ledger schedules and48 failed-header schedules. Eleven data-model controls were detected. These are finite supplementary checks over ordinary arrays and branch algebra. They execute no HIA, compiler, object, native entry, linker, Analyzer or guest.

The source contains82 functions,570 blocks and3347 operation/terminator lines, below the original128/1536/8192 limits. Its257108-byte compiler input remains below1MiB. Conditional source frame arithmetic lowers the public bound15048 to8584 bytes; the new maximum passes through open-truncate commit. Actual emitted frames, complete machine CALL paths and the unchanged65536 acceptance gate remain pending.

## Execution boundary

`original-compile-input.json` fixes the exact original provider transformation and the810457-byte views58c executable. It prepares two original empty-PATH compilations with the original strict helper's60-second per-call limit; no compiler was executed for this package. ROOT owns tool restoration, actual invocation, object review, native comparison, graph replacement and complete stack acceptance.

The independent source-review, actual object, native and stack slots are null. The unexecuted four-leaf intermediate source is retained under `history/`. All source and reference files are immutable Git blobs listed by the delivery manifest.
