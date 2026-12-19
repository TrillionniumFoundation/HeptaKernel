# Ready-selector caller source closure

This package derives eleven existing HIA modules from a fixed source snapshot. It redirects three leaf implementation calls and their twenty-four inherited copies to the canonical bit-scan selector. It preserves each module's original public ABI, kernel profile, existing function order and names, and all source bytes outside the declared call-target edits and appended private helper definitions.

The complete generated-source inventory is `candidate-manifest.json`, blob `7110c634c7d34ce389e731fdea0461cea589a0fa`. The eleven sources total 557,492 bytes. This source packet does not grant compile or runtime qualification; subsequent new compile-only observations have separate original records.

## Selected implementation closure

The base snapshot is `f5e201a115eb4f58353ddabce0922ded3ac4eba2`. The independently frozen dependency analysis is `4153a877385cd051b8bdc59382fdcc6cb6461182`, with scope peer READY `ee1b0bc809bb55ce03fd130599a0338c77c5a195`.

| Modules | Existing functions whose selector edge changes | New private pair |
|---|---|---|
| `x86_native_ready_exchange`, `x86_native_running_block`, `x86_native_idle_select` | Each module's `f0` | `f2/f3` |
| `x86_native_dispatch_policy`, `x86_native_reserved_policy` | `f2`, `f4`, `f6` | `f38/f39` |
| `x86_native_dispatch_compose`, `x86_native_dispatch_failstop`, `x86_native_terminal_dispatch`, `x86_native_frame_content`, `x86_native_restore_select`, `x86_native_stack_bounded_dispatch` | `f22`, `f24`, `f26` | `f38/f39` |

All paths above are existing `src/*.hepta` modules. The three leaf entry functions are complete inherited bodies in the eight derived modules. The new remapper checks those entire function bodies before changing any call, then checks the entire corresponding new bodies against the new leaf implementation after exact function-name mapping.

There are 27 source call-target changes: three original leaf calls and twenty-four inherited copies. Twenty are syntactically reachable from current exports; seven retained copies are unreachable in the current static graph and still follow the complete inheritance relation. This does not establish dynamic execution counts. Existing legacy selector definitions remain, including independent calls outside this selected inheritance relation. For example, deeper modules' `f31 -> f27` edges remain unchanged.

`src/x86_native_ready_claim.hepta` is the previously frozen reference and is not modified. `src/x86_native_reserved_compensation.hepta` and `src/x86_native_rollback_compose.hepta` are explicit unchanged inputs: their source does not contain the selected leaf implementations. Their historical test scripts nevertheless contain source-prefix checks that require separate maintenance.

## Exact preserved behavior at the source boundary

The leaf public entries remain four `u64` parameters returning `u64`, with the original privilege/atomic/read/write/trap declaration. Ready exchange keeps `exports(f0,f1)`; each other modified module keeps `exports(f0)`. The original first two header lines are retained byte-for-byte.

Ready exchange and running block still admit counts 1 through 32, preserve the running-bit exclusion, generation bounds, original compare-exchange operations, fences, stale result, and invalid result. Empty-ready exchange retains the current task; empty-ready running block retains its original result 64. Idle selection still admits counts 2 through 32, rejects any reserved idle bit or higher bit through the original guard, and retains its separate enter-idle, remain-idle, compare-exchange and generation behavior.

Those claims are established by complete source preservation: each existing stateful function differs at exactly its declared `pick` call's function target. The package does not infer atomic behavior, memory safety, IRQ behavior or scheduling correctness from source equality alone.

## Canonical private definitions

The leaf `f2/f3` suffix is exactly the 2,718-byte suffix of ready-claim source `e84c5d490e0d556a386af425a5f10414087d9bba`. Its selector is the complete `native_x86_ready_choose_bit_scan` function from `e200252d4345a9b75dc7d59ced5f9e73ef3c3a9c`, with only the function name and its provider target renamed. Its provider is the complete `native_linux_fls64` function from `e14280f013433cae97b001e80c2accbfbb2a4f32`, with only its function name renamed.

The eight derived modules share the same canonical pair under `f38/f39`. The largest existing identifier in the eleven-module family is `f37`; the new names are therefore absent from every original module. Each derived module appends exactly one pair. Existing identifiers and order are retained; there is no blanket numeric offset. All call references resolve to declarations in the same complete module, and there are no new external function dependencies.

The whole policy/reserved common prefix remains equal. Both original frame-content/stack-bounded inherited source intervals also remain equal after the change. These are byte relationships, not a renewed stack-budget qualification.

## Data-only generation and complete evidence

The new source producer is `tools/remap_x86_ready_caller_sources.py`, blob `e861f3ab45aa7741b2086bdea81c63bb375c37ab`. It uses standard Python file, hashing, JSON and text operations. It does not import or run any old test, generator, project module, compiler, HIA program, native object, loader or guest.

It reads sixteen exact original source files, 586,663 bytes, whose complete length, SHA-256 and Git identities are fixed in the program. It verifies the complete four-function leaf closure and canonical pair before deriving the inherited functions. It checks every unchanged function, every old declaration, complete forward/inverse source equality, all new local call references, and the common source intervals. All candidates are validated before the fresh output directory is created. It writes data files with mode 0600 and reads them back, followed by complete input/source/output postchecks.

The producer was invoked once for this dataset. The original tool terminal is `fb3749`, exit 0. `original/generation-execution.json` retains the full argv and tool result; `original/generation-tool-output.txt` preserves the tool's output field exactly. The original invocation did not create separately redirected stdout and stderr files, so the packet does not claim separate stderr custody.

`source-relations.json`, blob `1f78de6849867f3574b83d1c9d3befcbcaf8b399`, contains every full input identity, unchanged-function identity, exact changed line and original byte offset, complete original/new module identities, old/new function order, public exports, canonical pair identities and complete call graphs. The original inputs, all eleven outputs, the exact producer source and original terminal records are also retained in full, individually and in the data archive. No source or generated HIA was executed during preservation.

The invocation and its fixed inputs are documented in `execution-recipe.json`. Reviewing these saved bytes requires no producer replay.

## Source-prefix maintenance and remaining qualification

The prior memory-only composition checks assumed each leaf had only `f0/f1` and renamed those identifiers using a narrow regular expression. Whole-file composition with the new private pair would duplicate names and break the original prefix assertions. The separate maintenance work therefore verifies complete input closures, obtains a checked core representation for text comparisons, applies explicit function mappings, and preserves the existing `composed` value required by the later assertions.

That core representation is only a data view for source assertions. Runtime build input must remain the complete original `sources` dictionary, including its verified private pair. Existing source assertions must not be skipped, and blindly applying `+20` to shared helper references is not a valid mapping.

Nine existing test sources require those memory-only comparison changes; they include tests whose own HIA source is unchanged. The maintenance helper and exact test edits are a separate companion package. Old object hashes, old qualification report schemas, old native/guest results, and prior stack limits are not automatically renewed by this source change. Object expectations can be changed only against separately observed new compile-only outputs.

The canonical selector calls its `fls64` provider, adding a private call level to the selected path. Accordingly, the name `stack_bounded_dispatch` and an old successful stack report do not establish a bound for this new source. New stack evidence must be assessed separately, as must all runtime behavior.

This work migrates existing callers. It adds zero Linux library functions and does not change the component catalog count. It does not restart any stopped ordinary32 loader, owner, native, guest or unknown workflow.

## Independent candidate source review

Candidate source peer READY `c01e938699d71fececf06cfa980375a98b917888` independently checked all eleven complete sources and the fixed remapper. Its 326 JavaScript data relationships cover 194 original functions: 27 declared target edits, 167 unchanged functions, and 22 exact canonical private definitions. It reports no blocking source finding and does not execute the remapper, a compiler, HIA, objects, native code or guests. It keeps legacy test maintenance unresolved at its own snapshot; that work remains a separate companion delta.
