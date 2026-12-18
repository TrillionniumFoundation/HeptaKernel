# Original shared-VM bootstrap push inputs

The proposed change narrows only `push.paths` in `.github/workflows/native-hia-shared-vm-build.yml`. Manual dispatch, the broad original pull-request filter, branches, and the complete job body are byte-identical to the original workflow. No check, command, limit, or artifact step is removed, and no job is marked successful by skipping it.

## Input boundary

The current whole-file closure has 261 paths and 5,196,325 bytes at `80a2582ceb3283b67723af49a1aeddf2e81b0714`. Every path was fetched in full and hashed. The same identities and modes remain in tree `1a5a98eb8cc9a76cd360896dba6a9c00443fb289` at `6e7fab86fcf3e4573030e94d331f060933a13a18`.

The original static component inventory accounts for 257 of these paths. The workflow itself, Core bootstrap entry, CI recorder, and `.gitignore` add four. The historical original static receipt also declares 257 sources, but it does not contain an expanded path table; the proposal does not claim that such a table was recovered.

The original bootstraps read `compatibility/*toolchain-lock.json`, so that exact glob remains. It currently matches 16 files. The original Python inventory also probes declared imports under the repository root, `tools/`, and `tests/`. Of its 1,103 candidate paths, 944 are currently absent. Those exact paths also trigger, so adding a previously absent declared input does not silently bypass the gate. They are not claimed as existing files or counted as read bytes.

The final filter has 1,189 literal paths and that one glob. Its size is the result of preserving the existing dynamic lookup boundary. No broad `src/**`, `compatibility/**`, `tests/**`, or `tools/**` remains in the push filter. The PR filter retains them exactly as before.

## Observed unrelated pushes

The official commit responses for `80a2582ceb3283b67723af49a1aeddf2e81b0714` and `c9b51333296657d1e50afba03c9ca5eca6bd366f` contain 42 and 19 changed files. The old push filter matches 9 and 2 of those paths. The proposed filter matches none, while matching every current original input and every declared optional lookup path. Saved run metadata records the corresponding original workflow runs 50186489527 and 50187173269. These are path-filter comparisons, not new CI executions or claims about who cancelled a job.

## Review and maintenance

`input-catalog.json` records complete file identities. `input-trace.json` records the actual inventory function text, explicit data groups, import lookup paths, and the existing import graph. `source-relation.json` contains the unique full before/after push block and verifies reversal to all 11,614 original bytes. The unchanged suffix beginning with `pull_request` is 11,289 bytes.

If an existing source adds an input, its own edit still triggers the gate. Update this explicit closure in the same change so later edits confined to that new dependency also trigger. The broad PR trigger remains as the original review gate.

This package contains only source text and read-only evidence. No AST/YAML evaluator, bootstrap, compiler, HIA model, native program, CI run, or ref update was invoked for this change. ROOT will review and integrate the proposed workflow.
