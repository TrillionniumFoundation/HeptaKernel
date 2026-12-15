# Exact malformed-provider errno correction

This is source-only evidence for functional candidate aeae4fc530d733e8a3f6ece377deafe10413c880. It retains the parent-reported first complete preparation failure at `ram/map-malformed/prepare`: exit 1 after 11.4537 seconds, zero subject entries. No original failure is relabelled PASS. This author did not execute Python, a model campaign, a compiler, a subject, a provider or a guest.

## Cause

The disabled E820 row has base UINT64_MAX and length 1. The unchanged complete E820 provider validates its extent before interpreting attributes, so it returns raw status 6 and reply [6,0]. The unchanged RAM HIA `wm_protocol_result` maps that nonzero status to full-u64 -EINVAL. -EIO is reserved for a raw-zero return whose complete reply is inconsistent.

The independent RAM oracle already applies the same rule, and its original RAM cases use -22 for the identical malformed row. The mapping case literal was wrong. The adjacent zero-length module fixture also produces raw status 6 and therefore requires -22; that companion correction is source-confirmed, not a second observed failure.

The original boot-header predicate does not inspect individual E820/reservation extents. Thus these inputs reach the corresponding original provider. This conclusion does not depend on random seed or on inaccessible memory.

## Exact change

Only the two expected mapping-case tuple results change from -5 to -22. Prepare/check each receive both inputs, so four designed rows have corrected expected return values. Their buffers, stage labels, calls, names and strict assertions remain unchanged. Reversing those two substitutions reconstructs the complete original 38,267-byte case file. The new file is 38,269 bytes.

The host changes one exact case-source SHA-256. Reversing that one global constant reconstructs the complete prior host; all 35 top-level complete function/class segments remain byte-identical. All six native pins, all full static workflow steps, all root/guard/tail reads, retained/dormant lifetime requirements and all EOF comparisons remain unchanged. Two documents record the failure, correction and exact identities.

The inventory is still 7,940 rows = 690 prepare + 7,250 check, 528 root reuses, 23,292 allocations, 7,748 lifetimes and 48 dormant roots. The complete corrected preparation must run before any behavioral claim.

## Evidence

`report.json` binds complete original sources and exact source sequences for both providers, RAM transport and boot admission. It includes every top-level cases/host segment identity, full inverse reconstruction, all four new file identities and the explicit parent-reported failure boundary.

The production HIA/ABI, mapping oracle, RAM oracle, original providers, compiler/gate rules, fixed stack policy and complete workflow are unchanged. This evidence grants no new model PASS, host PASS, hardware authorization, physical mapping, retirement, zeroing, lease, syscall or guest qualification.
