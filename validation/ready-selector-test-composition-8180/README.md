# Ready-caller test composition maintenance

## Change

This packet maintains the source-composition assertions for the fixed eleven-module candidate family in READY `faa92cf20985b92486d09a2bf7dd8cf2a3870a2b`, manifest `7110c634c7d34ce389e731fdea0461cea589a0fa`. It adds one pure source helper and changes fifteen existing test files. It does not run those tests.

Nine tests replace their historical two-function prefix construction with complete function/reference mapping. Six additional direct consumers receive only object-digest literal updates. All 56 changed object literals are bound to the complete actual output table `2c6df044eeff121e9a2d17b6a998067d3d6f737c`, representing ROOT's eleven original compiler pairs. Existing None expectations remain None. No historical result or original run is relabelled.

The nine composition tests are dispatch_policy, reserved_policy, reserved_compensation, rollback_compose, dispatch_compose, terminal_dispatch, dispatch_failstop, restore_select and frame_content. The six digest-only consumers are running_block, idle_select, idle_stay, idle_rollback, idle_exit_rollback and ready_compensation.

## Pure helper contract

`tests/x86_ready_caller_source_support.py` exposes:

```python
comparison_cores, composed, reserved_plus20_body = ready_composition(sources)
```

The original `sources` dictionary remains complete and unchanged. The returned cores are bytes used exclusively for source assertions. They omit a helper suffix only after the complete full module has been checked. They are never passed to a compiler or substituted for runtime source inputs.

The helper has no file I/O, project imports, subprocess, object loading or guest operation. Its only imports are future annotations, hashlib and re. Five complete pure parsing/mapping functions are copied exactly from the fixed remapper `e861f3ab45aa7741b2086bdea81c63bb375c37ab`; their exact byte spans and identities are retained.

Checks cover the complete function order and source partition; public exports and private helper status; all local call references; the complete canonical f2/f3 pair and retained old f1; every full mapped leaf entry and old selector, including the unreachable running-block copies; and the exact shared f38/f39 pair. Both helper functions are checked before their sole trailing copy is omitted from a comparison core.

The policy prefix maps all leaf declarations and their references explicitly. The reserved +20 mapping changes every old core function name while retaining the shared f38/f39 references by identity. It also compares the mapped functions with their complete dispatch_compose copies. It neither blindly offsets new helpers nor removes unverified functions.

## Preservation of existing runtime code

Every composition test retains its original complete byte sequence from `record=` through end of file. Existing top-level runtime helper functions are unchanged. The original full `sources` dictionary still supplies builds and source mutants. The eight later `sources["reserved"].startswith(composed)` assertions remain literally unchanged; their common prefix still holds.

The new comparison variables are confined to the source-relation prelude. All existing assertions remain present. The successful independent data checker verifies the same total AST assertion count and a full inverse transformation for every changed test: revert the declared object literals, remove the one new import where applicable, and restore the exact declared prefix span. The entire original test must then match byte for byte.

The six additional consumers have no new import, helper call, branch or worker change. Their complete inverse consists solely of replacing the explicitly listed digest literals.

The stack_bounded_dispatch test remains unchanged at Git blob `e36dd669ace3086fc3b94f18baa584815c316e72`. Both of its original source-prefix/span assertions still hold for the new candidates. This says nothing about its historical 196 runtime cases or machine-code stack budget.

## Actual new data checks

| Record | Original terminal | Outcome |
| --- | --- | --- |
| data-check-01 | de98fb, exit 1 | Preserved checker-context failure |
| data-check-02 | 259fca, exit 0 | Complete source-data checks passed; empty stderr |
| Complete scene preservation | f9fe99, exit 0 | All 68 archive members and original postreads passed; empty stderr |

The first checker rejected a single extracted forward_compose f0 because its mapping routine lacked the containing module's declaration context. The corrected checker receives that explicit parent context at that extraction. The source helper and test patches did not change as a result of this checker failure. The first method, result, full stderr and terminal remain retained.

The successful check used 21 whole HIA source inputs totaling 726,962 bytes. It checked fifteen complete composition relations, nine helper input subsets and ten refusal controls. The controls include a missing provider, changed canonical bytes, an exported private helper, an unresolved call, changed inherited guards, an unmigrated unreachable copy, a wrongly offset shared reference, duplicate definitions and trailing unaccounted bytes.

It also checked all fifteen old/new test pairs, all 56 digest bindings to the actual compilation table, five exact copied helper functions and every original assertion count. All 58 input files were reread unchanged before the successful result. No old test module was imported or called; no HIA program was interpreted, compiled or executed.

Source call-graph depth for stack_bounded_dispatch is seven function frames before and after the change, with 30 old versus 32 new source functions. This is only a syntactic depth observation. It is not a byte bound. The 15,352-byte nominal budget and any new machine-code analysis remain separate; this packet transfers no old stack or scheduler qualification.

## Complete custody

The deterministic archive retains 68 files totaling 2,122,841 bytes: the full 58-file declared input set and ten records comprising both methods, both results, both stdout/stderr pairs and both original terminals. The failed run stopped early; the archive's common declared input set must not be mistaken for a claim that the failed method completed all reads.

The gzip archive is 316,838 bytes; its complete base64 representation is 422,453 bytes. The preservation method checked whole base64 and gzip recovery, the complete tar inventory, every regular data member and all original source files after reading. Each tar member uses mode 0600; the original source modes are recorded separately. No archived code was run or imported during preservation.

`custody/archive-index.json` maps every portable archive member to its original path, role and full byte identity. It includes complete originals and candidates, so the inverse proof can be reviewed without depending on a mutable checkout. The preservation method, control, original stdout/stderr and terminal are included outside the archive to avoid circular self-identities.

## Scope

This closes the identified source-composition and known object-expectation maintenance for this fixed family. The affected source/test search is bounded to the previously selected inputs, not a claim about every possible repository consumer.

The component catalogue count does not increase. No old native owner, guest, scheduler, stopped workflow or runtime qualification is resumed. ROOT remains the sole ref writer. Subsequent selector adoption must use a separate frozen source batch and preserve this packet and its original data results unchanged.
