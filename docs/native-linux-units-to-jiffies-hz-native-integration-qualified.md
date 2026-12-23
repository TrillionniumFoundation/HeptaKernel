# Qualified forward LP64 units-to-jiffies shared source integration

The 21-component source integration passed its unique 199-control campaign. The ordinary runner now has explicit source-level wiring for `native_linux_msecs_to_jiffies_hz_v1` and `native_linux_usecs_to_jiffies_hz_v1`, together with the current SSA-corrected source bindings for the two preceding jiffies-to-units components. Machine qualification remains a separate stage.

The original frozen [integration proposal](native-linux-units-to-jiffies-hz-native-integration.md) remains byte-identical because it belongs to the tested input inventory. This document records the later actual result. The original reports and streams are under [the source-r1 evidence directory](../validation/native-linux-units-to-jiffies-hz-integration-20261223/source-r1/README.md).

## Contract and source changes

Both new exports accept two full raw u64 scalar carriers and one exact eight-byte mutable output. Their ABI is `[1,1,7]`, four flattened words, result1, effects12 and contract1. The supplied-value leaf normalizes units and HZ to their low u32 values; the caller and recorder preserve the full input carriers. HZ is admitted from 12 through 12,287. Invalid output shape or HZ returns raw EINVAL while preserving the complete output root.

The complete little-endian eight-byte result is separate from the status. Signed-millisecond sentinels and threshold saturation produce MAX_JIFFY_OFFSET as output data with status0. The existing numerical source26 and independent adapter16 remain the authorities for the Linux arithmetic order, including fixed-point multiplication/addition wrap and large-HZ results wider than u32.

Four additive edits extend the generic runner: component registration, explicit corpus-adapter routing, the component-scoped reader for all 28 author data pins, and offsets 0 through 7. Twenty previous component policies retain their exact behavior. The complete GuardedRoot class, compiler/link/ELF checks, loaded text and export-address checks, sealed loader, stack policy and saved verifier remain the parent implementations. The static helper is still `8ee2dcae191015a71a8301a4559e853da09a16a6`.

The source launcher adds the original forward26 branch with its exact 38 functional inputs and eight original observation lists. It preserves the original counter difference from intentional interpreter refusals. The units64/word calibration binds all ten published SSA source files and their actual 26/28 source-method counts. Make preserves the prior command/logging macros; each workflow event receives the same nine additions while retaining its own complete ancestor path list. This work did not dispatch a workflow.

## Actual source qualification

Root started preparation `1a2a5144fbb-d253-165aa` once and source controls `1a2a51a6ff9-d253-16662` once. Both exited 0 with complete durable logs. Preparation produced 307 exact input records and retained both original parent inventories, 283 and 45 files, without byte or mode changes.

The source job ran all 199 controls: 149 unchanged shared method bodies; five bounded complete-parent restorations; two exact ABI-identity updates retaining the original assertions; 28 unchanged previous adapter methods; and 15 new current forward controls. Every method is present once in the complete stderr stream. There were zero failures and zero errors.

All 307 input identities match selection, manifest, before/after inventories, inner report and saved snapshots. Both the complete read set and the read set during controls contain exactly those 307 paths. The 43 loaded project modules match the same declared identities. The auditor's isolated Python process used `-I -S -B` and the existing fresh-output cache handling, import restrictions, mutation accounting and actual `dir_fd` attribution. Its complete report records zero compiler, decoder, gate, native load/call, privileged or guest execution.

The original forward source26/adapter16, previous leaf suites and the independent SSA26/28 suites were not repeated. The measured 307 is a source-control and snapshot inventory, not a substitute for a future native dependency closure.

## Complete synthetic observation scope

The original 52,473 forward cases were retained, including names, raw inputs, output shapes and expected full bytes. The new controls produced 419,784 synthetic records across eight offsets. The two exports account for 209,800 and 209,984 records. The result partition is 419,160 successes and 624 refusals.

The observer checks full output bytes, both guards, padding, pointer/length geometry, raw arguments, statuses and absence of unintended root mutation. Before and after each span together cover 63,779,160 bytes. Current-source negative controls also reject changed result words, guard/shape/address drift, incorrect fixed-point rounding and truncated wide results. The 267,113,152-byte original JSONL remains preserved with its exact hash and mode. These are source-level model observations; native addresses, loaded code and actual calls were not involved.

The older cyc2ns, mult_shift, limits, clockevent, nsecs, units64 and word synthetic groups remain in the same original campaign. Their complete output identities are retained in the outer report.

## Regression history and remaining qualification

The f6 automatic CI run failed in the original shared184 source stage because the shared launcher and two ABI assertions still held pre-SSA identities. Original run/jobs metadata and complete units64/word logs remain in the evidence directory. The successful source199 campaign is a new, separately identified result and preserves those failures.

The original unexecuted forward list/map defect and its exact correction are also retained. No source or machine failure was overwritten, and no admission, compiler limit, metadata rule, guard or stack threshold was relaxed.

This checkpoint establishes the integration's source/model control result. A future ordinary compile, full exported stack review, loaded-text/address validation, sealed host campaign and saved replay require their own actual evidence. No new syscall, hardware clock, default runtime, owner, privileged or guest path is introduced by this source checkpoint.
