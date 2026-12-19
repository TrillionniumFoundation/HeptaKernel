# Next ready-selector call-site source scope

Status: **READ_ONLY_SOURCE_SCOPE_AND_PROSPECTIVE_TEXT_RELATIONS_PASS**. This is a fixed source-scope decision. No proposed source change is applied by this packet.

The complete 16-source inventory from scope `4153a877385cd051b8bdc59382fdcc6cb6461182` is overlaid with the 11 frozen candidates in manifest `7110c634c7d34ce389e731fdea0461cea589a0fa`. The 19 selected tests use the 15 maintenance candidates where present and the four unchanged originals otherwise. The current helper/test package stays `42295a081861b8a087886e06146b6580e8198873`; those sources are not modified here.

## Exact next closure

One new V8 text audit checked 39 complete inputs totaling 1,277,731 bytes, each bound by byte length, SHA-256, and Git blob ID. It found **23 old-selector calls in nine modules**, all reachable in each module's syntactic exported-function call graph. Graph reachability does not assert that every branch executes. The 38 old-selector definitions remain, including retained public reference exports.

The complete caller bodies fall into three exact families after explicit renaming: nine copies of idle-compensation f0, eight of reserved-compensation f0, and six of dispatch-compose f31. Thirty-five complete function-inheritance relations were checked.

| Source | Current fixed Git blob | Selected calls | Pair action |
|---|---|---|---|
| `src/x86_native_dispatch_compose.hepta` | `07ac080af3dfedbc2c01cea9dcb4b9c243f98db9` | f12/choose: f13 → f38; f10/preempt: f13 → f38; f31/choose: f27 → f38 | Reuse f38/f39 |
| `src/x86_native_dispatch_failstop.hepta` | `798aded6468a268b26a63cb9c1c4b8f0869f239e` | f12/choose: f13 → f38; f10/preempt: f13 → f38; f31/choose: f27 → f38 | Reuse f38/f39 |
| `src/x86_native_frame_content.hepta` | `99f4e12ba3dc1a8b621045ae9aea7cf8c6e5a966` | f12/choose: f13 → f38; f10/preempt: f13 → f38; f31/choose: f27 → f38 | Reuse f38/f39 |
| `src/x86_native_idle_compensation.hepta` | `5ed051e76e266492f3a920a4fdcfb6189113494e` | f0/choose: f1 → f38 | Append f38/f39 |
| `src/x86_native_reserved_compensation.hepta` | `2f5eea43b7ed83ed1819371d185094bbd4f18c8b` | f4/choose: f5 → f38; f0/preempt: f5 → f38 | Append f38/f39 |
| `src/x86_native_restore_select.hepta` | `af484108c0402f599649b6c09696971081daeeeb` | f12/choose: f13 → f38; f10/preempt: f13 → f38; f31/choose: f27 → f38 | Reuse f38/f39 |
| `src/x86_native_rollback_compose.hepta` | `d761a246dd9e78620038c7064b2255180ee9f6d2` | f12/choose: f13 → f38; f10/preempt: f13 → f38 | Append f38/f39 |
| `src/x86_native_stack_bounded_dispatch.hepta` | `5830f63c108abc299d63ced1e45cbdebade3f0fe` | f12/choose: f13 → f38; f10/preempt: f13 → f38; f31/choose: f27 → f38 | Reuse f38/f39 |
| `src/x86_native_terminal_dispatch.hepta` | `22472622da2d4fe8235603d51f5d4d8b7f1949ef` | f12/choose: f13 → f38; f10/preempt: f13 → f38; f31/choose: f27 → f38 | Reuse f38/f39 |

All nine sources retain `exports(f0)` and every old function declaration. Only the selected JSON call-target fields change. The three compensation sources append the same complete canonical f38/f39 pair already present in the six larger candidates; those six retain their pair unchanged.

The prospective text exists only as audit data. Exact prospective identities make future implementation reviewable. No candidate file was written. For this exact text projection, local calls resolve, public exports stay unchanged, all other complete functions remain identical, and direct calls to legacy selectors drop to zero. This does not delete their 38 definitions or establish runtime caller equivalence.

## Guards and complete inheritance

Idle-compensation f0 maps to reserved-compensation f4 with f1→f5; its pointer, count, ID, generation, absent-current and clean-bitmap checks and compensation operations stay unchanged. Reserved-compensation f0 maps to rollback f10; its count/ID admission, idle/wake and reason routing, count-1 calculation, selection comparison, and original compensation calls stay unchanged. Dispatch f31 is identical across the six larger inputs. Its packed-field decoding, checked shifts, bitmap/mode checks, idle choice and generation checks stay unchanged. The surrounding export still calls its existing f30 admission before f31; neither is executed by this audit.

The complete reserved-compensation declarations map `f0/f2/f4/f5 → f10/f11/f12/f13` into rollback. Rollback is inherited into dispatch with only f0→f17. All canonical helper references keep their f38/f39 identities. Typed signatures and effects remain unchanged.

## Minimal helper and composer maintenance

A future helper revision must add three roles: idle_comp, reserved_comp and rollback_compose. It must validate their full function orders, public exports, complete local call closure, exact canonical suffix pair, and complete idle→reserved→rollback maps. Only then may it omit the already-verified suffix in comparison cores.

The full original sources dictionary must remain the input to builds and runtime workers. Comparison cores are data for assertions; they are not complete standalone build inputs.

Eight affected full prefix relationships were checked with new independent text operations. The reserved-policy +20 map keeps f38/f39 references unchanged. The four original frame-content edits remain exact. **All nine current composer prefix blocks and assertions can remain byte-for-byte unchanged**, once the helper implements the stated new checks. Both original stack source-prefix assertions also remain byte-equal. The current helper does not yet implement the new roles; this packet does not claim that it accepts them already.

## Complete object-expectation scope

A separate new text audit bound all 19 complete test inputs and the full current compiler-output table `2c6df044eeff121e9a2d17b6a998067d3d6f737c`. All eleven current object digests were checked. Their occurrence counts are 15, 13, 11, 9, 8, then six zeros, totaling the existing 56 maintained literals.

Every reference to the six downstream source filenames was classified: fifteen file-table entries have an explicit None expectation, while two are direct stack/frame source reads. None of the six current downstream object digests is a fixed literal in these tests. The stack test retains dynamic full parent-report object SHA checks for frame_content and secondary objects. Those requirements are not waived, and a compiler table cannot substitute for the runtime-qualified parent report required by the old test.

The next batch has **23 pending SHA literals in ten test files**: idle-compensation ten, reserved-compensation seven, rollback-compose six. Each exact line and whole test identity is recorded. Replacement values remain null until fresh complete object outputs exist. Existing None expectations stay None.

## Evidence and limits

`audit-source-scope.js` and `audit-current-object-pins.js` are pure functions over supplied strings and an identity callback. They import nothing, read/write no files, launch no processes, evaluate no HIA operation, and call no existing helper, test, compiler, or old method. One functions/V8 observation for each is preserved. The complete fixed input manifests are embedded in the methods.

The source audit parses complete headers/function spans, checks all local references, applies explicit maps, compares whole functions, and checks exact inverses for changed caller text. It is source/data analysis, not a HIA interpreter or target execution.

New complete source bytes require new complete compiler-output bindings. Current eleven-source outputs and the current machine-code stack analysis remain evidence only for their current inputs. Additional f38→f39 calls can change future stack peaks. The next exact stack object needs a new byte/frame/call/CFG budget review. No old runtime count, guard/canary result, or stack bound transfers.

No compiler, native object, guest, old project method, existing helper, stopped owner path, or Git ref was invoked or changed. The finite scope is sixteen selected sources, three unchanged composition dependencies and nineteen tests, not a new whole-tree scan or full Linux-rewrite closure.
