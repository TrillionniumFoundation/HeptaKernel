# Remaining ready-selector source-maintenance scope

## Decision

The first proposed batch consists of eleven existing HIA modules: the three leaf callers `ready_exchange`, `running_block`, and `idle_select`, together with eight modules that contain complete renamed copies of those callers. A new pure-data function remapper can maintain this source closure. Publishing only the three leaf edits would leave the selected legacy composition assertions inconsistent with the changed inputs.

This packet changes no product source, test, object pin, ledger, workflow or reference. It records complete input identities, the actual new text-analysis result and the precise relationships that the implementation needs to preserve. Runtime scheduling, atomic transactions, IRQ handling and whole-kernel qualification remain separate.

## Fixed evidence

The snapshot is `2935ae53832842a63f86236cfe091f7f417c4a87`. Its complete `src` tree `61393f9ddc30af87fe36d8449a78cad41019d093` and `tests` tree `0644a2b294b1e00984ac4c162ad9a6f0c3cf4402` are identical to those at the earlier checkpoint `f5e201a115eb4f58353ddabce0922ded3ac4eba2`.

The bounded review read all sixteen selected HIA sources, totaling 590,115 bytes, and nineteen selected test sources, totaling 566,096 bytes. The two complete canonical component sources were also fetched and hashed. `input-manifest.json` fixes their paths, lengths, SHA-256 digests and Git blob IDs.

The historical caller audit is READY `62600992d5159b8b58719813cb1c11dc28031b02`, from audited source snapshot `9463e097d11298cfb665800d56f2f77c89a5fede`. Its 497-file inventory and original method were read as evidence; the original method was not run. The pinned blocker ledger and complete ready-claim source relation `27694b39289562380e4dcf3464f4ba45b7ff3f6b` are indexed separately in `historical-context.json`.

The ledger at this snapshot still records full ready-claim module compilation as pending. That historical field is retained unchanged. The subsequently completed kernel-object data review, READY `abafbd13f3f47a63c9e31f5399f588802855bdc4`, is a distinct result and is not silently folded into the historical ledger.

## Counts and contracts

The original selector still appears 38 times across the sixteen sources. The adopted `ready_claim` module retains and exports its original `f1`, while its product `f0` now uses private `f2 -> f3`. Accordingly, “37 remaining” means the definitions in the other fifteen files; it does not mean the global old-definition count has fallen to 37.

Among those other 37 definitions, 29 product definitions are syntactically reachable from a module export, seven retained definitions are unreachable in that module-local call graph, and one is the standalone `ready_bitmap` baseline. Syntactic reachability does not establish an observed scheduler path.

All 38 old definitions have the same complete signature and body, allowing only the enclosing function name to change:

```text
(ready:u64,count:u64,current:u64) -> (u64) effects(trap)
```

For valid count 1 through 64, an in-range cursor and no bits above count, the selector chooses the first set bit strictly after the cursor and then wraps. A valid empty mask returns 64; invalid input returns 65. The candidate uses the same guards, handles cursor 63 before forming a shift by cursor plus one, isolates a nonzero lowest bit and obtains its index through `fls64 - 1`. The candidate's complete renamed function and the provider's complete `native_linux_fls64` body exactly match the private helpers in the adopted ready-claim source.

This common pure selector contract does not make the enclosing public entry points interchangeable:

| Enclosing source group | Public f0 arguments | Public effects |
| --- | --- | --- |
| ready_claim, ready_exchange, running_block, idle_select | Four u64 values | privilege, atomic, read, write, trap |
| idle_compensation | Five u64 values | privilege, atomic, read, write, trap |
| dispatch_policy, reserved_policy | Five u64 values | privilege, atomic, read, write, trap |
| reserved_compensation | Six u64 values | privilege, atomic, read, write, trap |
| rollback_compose and six dispatch/frame descendants | Six u64 values | privilege, atomic, read, write, trap |
| ready_bitmap baseline | Three u64 values | trap |

Exact parameter names and export declarations are recorded for every module. Only ready_claim and ready_exchange export the retained original `f1`; the other selected modules export `f0` alone.

For the first three leaf callers, the exact source contract retains the nonzero, aligned, low-canonical slot checks, generation checks, cursor checks, CAS operations, fences and invalid/stale returns. Ready-exchange requeues the departing task and returns the current task on its verified empty path. Running-block does not requeue it and returns 64 on the verified empty path. Idle-select requires at least two slots, excludes the reserved idle bit and higher bits from readiness, and has its own idle transition. None of these state-transition distinctions is removed by changing the pure selector call.

## Eleven-module source closure

Every path below is under `src/` and ends in `.hepta`.

| Module | Original inherited leaf entry/selector pairs | Role |
| --- | --- | --- |
| x86_native_ready_exchange | f0/f1 | Leaf |
| x86_native_running_block | f0/f1 | Leaf |
| x86_native_idle_select | f0/f1 | Leaf |
| x86_native_dispatch_policy | f2/f3, f4/f5, f6/f7 | Three leaf copies |
| x86_native_reserved_policy | f2/f3, f4/f5, f6/f7 | Three leaf copies |
| x86_native_dispatch_compose | f22/f23, f24/f25, f26/f27 | Three leaf copies |
| x86_native_terminal_dispatch | f22/f23, f24/f25, f26/f27 | Three leaf copies |
| x86_native_dispatch_failstop | f22/f23, f24/f25, f26/f27 | Three leaf copies |
| x86_native_restore_select | f22/f23, f24/f25, f26/f27 | Three leaf copies |
| x86_native_frame_content | f22/f23, f24/f25, f26/f27 | Three leaf copies |
| x86_native_stack_bounded_dispatch | f22/f23, f24/f25, f26/f27 | Three leaf copies |

The new text checks found 27 complete leaf-entry matches: three self matches and three in each of the eight descendants. Each comparison changes only the original f0/f1 symbols to the specified destination pair. It compares the full function, including guards and state transitions.

Reserved-policy's prefix before its own f0 is identical to dispatch-policy's corresponding prefix. The indirect stack relationship also holds: stack content before f37 equals frame-content before f34, and their entire f36-to-before-f0 helper spans match.

The running-block copies f4 in reserved-policy and f24 in the six large descendants are syntactically unreachable, but their calls still belong to the exact source-inheritance relation. A remapper that only edits reachable calls would leave those complete inherited function relations inconsistent.

Neither reserved_compensation nor rollback_compose contains these three leaf implementations. Their sources therefore need no change solely to propagate this first batch. Their selected tests still contain the policy-prefix assertion and require expectation maintenance. Idle-compensation and the separate compensation/rollback selector calls remain candidates for a later explicit source batch. The standalone ready_bitmap baseline remains a useful independent reference.

## Existing composers and assertions

The nine selected composition programs are tests for dispatch_policy, reserved_policy, reserved_compensation, rollback_compose, dispatch_compose, terminal_dispatch, dispatch_failstop, restore_select and frame_content. Their complete original Git identities and exact files-map/prefix code spans are in `scope-and-dependencies.json`.

These programs read source files, assemble prefix bytes in memory and assert correspondence. In the selected complete test files, no generator writes these assembled bytes back to `src/`. The HIA modules are frozen self-contained sources, and all observed call targets are local declarations. Compiling a changed leaf alone therefore does not update its copies in descendants.

The original three-leaf rule rewrites only f0/f1 to offsets 2, 4 and 6. The actual new text witness appends the candidate f2/f3 pair independently to each leaf, without running an old composer. Applying the historical rename expression to those texts produces four f2 definitions and four f3 definitions in the assembled prefix; it no longer equals the policy prefix.

Further selected contracts include the reserved-policy +20 mapping into dispatch_compose, fixed wrapper renames f32/f34/f35 through terminal/failstop/restore, the four exact frame-content substitutions and its inserted f36 helper, and the stack module's indirect frame-content assertions. These need complete function/reference mapping rather than a two-function assumption.

The greatest existing function number in this eleven-module family is f37. A uniform f38/f39 pair is unoccupied throughout the family and is a feasible implementation choice. It does not, by itself, make the historical text rules valid: an unmodified +20 rule would turn that pair into f58/f59, and literal full-source prefix placement still matters. The exact old public numbers, exports and other functions must remain unchanged; the new helper pair and all references to it need explicit mapping. Per-module fresh pairs in the raw scope result are only local proposals, not stable embedding assignments.

## Object expectations and validation boundary

The old downstream tests bind exchange object SHA-256 `90c793a1e883c04157366e0ef2f6bc210afea7b32d8397c5f811b9b664a1c2a1`, block `be1fd771bc74c730e29c6870efe121edbef534d61f14b6b5c7d2f057b34346f2`, and idle `17ffdc9a5a27d7aaa31e6a6affc6dd7e61d6f89c551e3830d81f5fb863b990fd`. These are historical expectations, not new object identities. The standalone exchange test has no hardcoded own-output SHA; running-block pins the exchange dependency; idle-select pins exchange and block.

Source assertion maintenance and future object-pin maintenance are distinct. New output pins require separately observed complete compilation outputs. Neither new source correspondence nor a new object digest transfers the old native, guest, stack-budget, scheduler or concurrency qualification. The stack test additionally requires an original 196-case parent result and performs object-dependent bounds checks; none was rerun here.

The search for source-writing generators is bounded to the sixteen selected HIA and nineteen selected test texts. No repository-wide absence of generators or other consumers is claimed.

## Actual work and files

`scope-method.js` is the exact new 7,034-byte pure JavaScript function used once in the functions V8 environment. It takes complete source/test text records and an identity helper. It hashes inputs, compares complete selector signatures/bodies, constructs module-local call graphs, derives syntactic reachability and builds the three-file collision witness as text. `identity-helper.js` is the exact helper supplied during that analysis. `scope-result.json` preserves the returned result. The separate complete-function inheritance and canonical-helper comparisons are recorded in the dependency manifest and execution note.

There was no host process for this audit, so no process exit code or stderr is fabricated. The execution note records that distinction explicitly. No original project module was imported, no old audit or composer was invoked, and no HIA model, compiler, object, native owner, guest or workflow ran.

A future implementation can close the identified source-maintenance relation using fixed whole inputs, complete function/reference parsing, exact allowed call-target substitutions, canonical helper bodies and exhaustive source correspondence checks for this bounded family. Actual compiler and runtime validation remain separately reviewable work.
