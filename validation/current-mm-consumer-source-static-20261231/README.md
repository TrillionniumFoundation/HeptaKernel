# Current-MM ownership and usercopy consumer: source, owned bytes, static objects

Source commit: feb0e77de5dddaee7119ff0c9f4bb38135c05881.
Earlier drafts: d7ab864797eb010727ba47d91e9749418df4138c and 965b5646797a06a65932efa1fc90497d9c1bcc2d.

This checkpoint adds two real ordinary HIA modules and preserves their complete evidence. It leaves the original owner/planner files, original ABIs, default routes and qualified pins unchanged. New native/guest execution is zero. Runtime, complete-stack and privileged terminal qualification remain HOLD.

## Results

| Boundary | Exact result |
| --- | --- |
| Original owner/planner preservation | Both complete byte inverses equal the frozen originals |
| Final source interpretation | 9 tests, 75 actual HIA calls, zero failures/errors |
| Interpreter budget | Original 20000000-instruction bound retained; maximum observed 1481390 |
| Original compiler outputs | Three relocatable objects, 3 compiler calls, all exit 0 |
| Closed static link | 286264-byte relocatable object; zero undefined symbols |
| Final source Git readback | All 12 new source/test/fixture/doc files read in full and compared |
| Original resume ZIP | Run 52949703838 / artifact 18326623437, 96962344 B, exact pinned SHA |
| Original nested archive | All 5697 members / 633719842 payload bytes, kinds/modes/size/hash, single XZ and tar ending checked |
| New evidence archive | All 1318 members / 22753628 payload bytes independently read back with the strict reader |

The current owner source is 81592 B, SHA256 04cd3191ffa2ac8c6e9bbe85c392faf7736ebef4d32df45ed87d5efd85c1e0fb.
The current planner source is 133979 B, SHA256 0ed26c28498b989303d5933f4056fdcdfa76be42e33e4e4e1b3a63110f2cd473.
The linked object is SHA256 517dc964d83a74a30d195f3649f1f3dc0254148af0befa515a58664a295f5b37.

The final planner really calls the current owner on HKXMC001/HKXMR001 phase-2 input and publishes HKUCP002. The tests check exact live allocation sets, pending/bootstrap separation, historical-six retirement and reuse, anonymous overlap, extra allocation bits, missing table bits, generation/root mismatches, user/data/table role separation, original permissions and prefix rules, complete plan bytes, writes, and unchanged input bytes. Its legacy branch calls the original provider and matches the full original plan and write history.

## Preserved refusals and corrections

The original draft passed owned-byte interpretation but the unchanged views compiler rejected its current-owner source with exit 2 and empty output. Three retained compiler-only variants establish the actual issue: unique function-wide block-parameter SSA names pass; a boolean-select rewrite alone still fails; both pass. The final source makes only the SSA naming correction. It retains the boolean select, predicates, constants and complete original legacy bodies.

The first fixture extraction failed on a source_inputs mapping/list assumption after its complete archive visitor returned. That source, exit status and traceback are retained. The corrected second extraction independently reads the complete original archive again before reporting success.

An initial original-ZIP materialization failed with workspace ENOSPC and produced no final file. That observed failure is explicitly transcribed; the same pinned file was then restored to the separate /tmp destination. The source readback file also explains a base64 line-wrapping comparison diagnostic; canonical bytes and the immutable blob identity match.

Across all retained source/data attempts there were 150 HIA interpretation calls. Across the failed build, three diagnostic variants and final build there were 8 compiler invocations. No generated object was executed.

## Archive contents

The 138536-byte evidence archive, SHA256 0de23b751daf82220aa698941a67f6c6512ff2a02bf825e585c10c85f79432a5, contains:

- Complete input and output byte arrays and write traces for both 75-call interpretation runs.
- Original failed compilation inputs/stdout/stderr/report and all three diagnostic source variants and outputs.
- Final three native objects, closed linked object, exact compiler/tool identities, command records and symbol output.
- All six initial draft source/author/ABI files, all twelve final files, and the complete original source dependencies used by the interpreter and generators.
- The corrected strict archive readback receipt, the original 65600-byte owned-context window as its 484-byte XZ fixture, extraction scripts and retained errors.
- Packing source snapshots and the final evidence summary.

The 96MB original ZIP and complete 633MB original payload are intentionally not duplicated. Their immutable Actions artifact, full transport receipt, selected original-file identities and exact fixture bytes are retained. The original BUILT/unqualified/zero-build-guests report is not rewritten or relabelled.

The original fresh run 52941398550 remains a separate identity. Its latest read-only observation during this checkpoint still had the original 24-case step 13 in progress. No fresh success is inferred from the earlier resume result.

## Scope

These are source/data and original-compiler results for an ordinary consumer. The ld -r result is not a HIA prelink gate, complete kernel composition, complete-stack proof or privileged execution result. The physical transfer, existing current-MM producers/coordinators, terminal ownership consumption, old-frame retirement, shared aliases, TLB invalidation and syscall return remain explicit integration obligations. Phase 1 covers pending bootstrap six plus eight; it does not impersonate a repeated-exec pending-current-eight mode.

See docs/disk-init-current-mm-v1.md and both explicit ABI records for the layout and remaining requirements.
