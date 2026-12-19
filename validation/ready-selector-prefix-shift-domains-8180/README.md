# Checked-shift domains before the three selector calls

The three fixed caller prefixes contain nine HIA checked shifts. Their source domains can be derived directly from the complete fixed source, without evaluating source code or target instructions. [The machine-readable derivation](shift-domains.json) binds the full source functions and preserves the remaining source-to-machine obligation.

| Caller | Source result | Shift count on a normal path | Source conclusion |
| --- | --- | --- | --- |
| f12.decode | gen | 32 | Always admitted |
| f12.check | marker | current, in 0..31 | Admitted after start.valid |
| f12.check | upper | count-1, in 1..31 | Admitted after start.valid |
| f31.start | hi | 32 | Always admitted |
| f31.start | reason | 16 | Always admitted |
| f31.start | dr | 6 | Always admitted |
| f31.start | sr | 11 | Always admitted |
| f31.start | upper | n-1 modulo 2^64 | Admitted exactly when n is nonzero |
| f31.start | currentbit | dep, in 0..31 | Always admitted when reached |

There are no checked shifts in the selected f10 prefix.

## f12: the entry guard excludes all three shift failures

Only the true branch of start.valid reaches decode. Its boolean conjunction includes count greater than one, count at most 32, and current less than count. The source edges preserve those values through decode and check. Thus the variable left-shift count is at most 31, and the variable right-shift count count-1 is in 1..31. The subtraction cannot wrap. The remaining shift uses constant 32.

This establishes absence of checked-shift failures in this prefix for any u64 entry arguments: rejected arguments leave through invalid before reaching the shifts. It does not characterize later blocks or their effects.

## f31: arbitrary entry and guarded entry have different domains

Write hi=packed>>32, n=hi&63 and dep=(hi>>6)&31. These masks give n in 0..63 and dep in 0..31 for every u64 packed value. The first four shifts use the fixed counts 32,16,6,11.

The upper assignment uses idle=(n-1) modulo 2^64 before the first source branch. When n=0, idle is 18446744073709551615, so this checked shift takes the source trap boundary. When n is 1..63, idle is 0..62 and the shift is admitted. The final shift uses dep<=31 and is admitted whenever reached. Consequently the sole possible checked-shift failure from an arbitrary f31 source entry is start.upper, and it occurs exactly when ((packed>>32)&63)==0.

A nonzero n alone does not establish all helper-domain guards, source branch acceptance or a valid selected task.

The actual source call in f32.predict has the stronger normal-return chain already established in the [caller source contracts](../ready-selector-caller-source-contracts-8180/README.md): normal f30 result zero requires f14 result one and dep<n; f14 result one requires 2<=n<=32. The relevant packed fields are preserved. Under that guarded entry, all six f31 shifts are admitted.

## Relation to the new machine work

The independent decoder retains all nine actual UD2 sites. The new prefix relation checker must still match every checked shift, condition, copied parameter and block transition before these source conclusions can be transferred to the fixed machine prefixes. At this document's source checkpoint, its original complete result has not yet been adopted.

Concrete mapping, accessible stack probes, physical nonaliasing, control integrity and absence of asynchronous interference remain separate premises. No callee execution, caller suffix, CAS/IRQ, runtime or whole-Linux gate is qualified by this source derivation.
