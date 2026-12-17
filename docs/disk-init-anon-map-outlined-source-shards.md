# Three complete-lifetime shards for the anonymous-map source campaign

The original single-process campaign remains a timed-out attempt. This package prepares three separate, bounded source-model jobs to cover the same complete original plan. It does not resume that process, count its partial progress as a PASS, reduce cases or raise the model or process limits.

The source candidate is `tools/check_disk_init_anon_map_outlined_source_shard.py.in`. Its active path, after separate review and parent-controlled activation, is the same name without `.in`. The current candidate has not undergone Python AST, fixture or HIA execution.

## Why individual histories stay together

The original `Campaign.buffers` does more than recreate each fixture. For a named lifetime, it keeps one actual `bytearray` per source variant and checks that its current bytes equal the next independently planned predecessor. `Campaign.check` then passes that same state allocation into the unchanged original source model. Request and reply buffers remain fresh for each case.

Consequently, splitting every global case modulo three would skip state transitions within a history. Resetting state from a fixture before each later call would remove the original continuous-state check. This candidate does neither. The complete `Campaign`, `Buffer`, `AccessObserver` and fixture-generation definitions remain byte-for-byte unchanged.

## Fixed partition of the original plan

The complete original `fixture-inventory.json` was recovered from the failed attempt as Git blob `6979f7da4f67684b2eec7581e171c96e11fc4ee9`: 3,288,110 bytes, SHA256 `4d49df1f5c4f8fd5bab28a2cad1dc31b7ebe0b849d3fbbc5f65f05dee328b11e`. It contains 1,190 **planned** cases, not 1,190 successful returns.

Each new process first performs the complete unchanged fixture and RNG construction. Before loading the original HIA model it requires the generated plan's complete bytes to have that exact identity. It then selects cases:

- An independent case goes to `(global_index - 1) % 3`, where saved indices start at one.
- A whole history goes to `seed % 3`.
- Original global relative order remains unchanged within each shard.
- The six alias attempts run only in shard 0.

The six actual saved plan seeds are 2026121208 through 2026121213. This assigns two complete histories to each shard.

| Shard | Independent cases | History cases | Total planned cases | Whole histories | Planned alias attempts |
| ---: | ---: | ---: | ---: | --- | ---: |
| 0 | 222 | 176 | 398 | 0 and 3 | 6 |
| 1 | 222 | 171 | 393 | 1 and 4 | 0 |
| 2 | 221 | 178 | 399 | 2 and 5 | 0 |
| Combined | 665 | 525 | 1190 | All six | 6 |

These counts were derived by reading the complete already-saved plan as data. No fixture enumerator, source interpreter or HIA entry was invoked to obtain them. The new `partition-data.json` records every assigned global ordinal and the full-plan identity.

The saved planned state chain was also checked directly: within every history the next state's full input bytes equal the preceding expected output bytes, and the final expected book matches the original history summary. This is a check of the original plan, not an observation of new model state.

## Preserved limits and operations

The source core remains `17640f77dd5ccaeb1a67042ca2006145cf1b286d`; the original and outlined HIA remain `0d384efb` and `e2cf73ce`. The selected pure fixture source remains `8fb9d238`.

Every source call retains the original 2,000,000-step and depth-32 limits. The planned CI child limit remains 2,400 seconds per process, with no retry. The original per-call journal and raw-trace limits remain unchanged. Each process creates a fresh ordinary Python model state, with no cross-process checkpoint or pointer. Each whole history still retains its original state allocation throughout all of its cases.

The profile hook only observes the original core's unchanged access-event method. Neither the core nor its method is replaced. The original full event-journal check and the narrowly declared eight-byte transition reread normalization are unchanged.

No native compiler, linker, prelink gate, emitted object, provider, library or guest is part of these jobs.

## Output and attribution

The CLI adds only the required `--shard-index 0|1|2` to the existing `--root` and `--output` arguments. There is no configurable shard count.

A successful shard uses schema `heptakernel.anon-map-outlined-source-model-shard.v1` and status `SOURCE_MODEL_DIFFERENTIAL_SHARD_PASS`. It reports its own completed-case count and source returns, the full 1,190-case planning count, its exact global ordinal list, two assigned history summaries and `combined_union_qualified: false`.

Each successful model output contains 25 regular files: 20 complete source snapshots, the original fixture-selection record, the complete original fixture inventory, a new shard-selection record, the full gzip trace and the original shard report. The artifact inventory excludes its own report and therefore contains 24 entries. Source snapshots include the unchanged original driver as an explicit baseline and the new driver separately.

The original file-writing behavior is preserved. Input snapshots and trace can have umask-derived nonexecutable modes. A CI wrapper must retain the actual mode of every member; it must not assume all model files have mode 0600.

All cases retain their original global row index. The saved-trace readback is changed only to accept the selected global index sequence and the shard's exact alias/history cardinalities. It still checks every selected case, full buffer, guard, original source receipt, event journal and persistent-state predecessor.

## Separate union review is required

Three shard PASS records are insufficient by themselves. A new pure-data union reviewer must bind three complete successful jobs at the same source commit, read every original archive and trace, verify the exact global partition and independently recheck all numerical and byte evidence. The required ordinary row set is exactly 1 through 1,190, once each. Every history must remain complete and entirely in one shard.

If that future review succeeds, it can report 1,190 original-source returns and 1,190 outlined-source returns across three processes, plus six pre-entry alias refusals. It must retain that sharded attribution. It cannot rewrite the original timed-out attempt into a single-run PASS or add its partial progress to the new totals.

The previous single-run saved-data reviewer remains unchanged. Actual shard pins and a combined result are still absent in this source package.

## Source difference and current status

The new candidate preserves 20 original top-level definitions and classes in full. Only `main` and `replay_saved_trace` change, and one pure post-construction selector is added. The 26 explicit literal changes can be reversed to recover the full original 56,419-byte driver.

An unexecuted drafting mistake initially reused `selection_raw` for both fixture and shard selection. The next candidate gives the new record its own `shard_selection_raw`, preserving the original fixture-selection final byte binding. The earlier draft and this exact correction are retained as source history; neither draft was executed.

The next source draft also contained a manually transcribed 61-character plan SHA256. Root and peer review caught that mismatch before any execution. Only that literal was corrected to the complete 64-character identity of the original saved plan; the old candidate remains preserved. No source-model budget, fixture or semantic operation changed.

The current evidence is complete source/text review preparation and actual byte-only analysis of the saved plan. Python syntax, source-model execution, independent union review, native behavior and runtime activation remain separate steps. Full Linux acceptance remains HOLD.
