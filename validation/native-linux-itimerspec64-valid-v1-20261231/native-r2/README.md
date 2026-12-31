# itimerspec64-valid: native input and preflight results

This commit publishes the four final native adapter, campaign, contract, and qualification sources, together with their complete source preparation history. The original-C native builder and its 22 successful contract tests are already published in the preceding native-r1 record.

## Observed results

- The first 32 adapter/owner contract tests passed. They use synthetic saved observations and do not call native targets.
- The first plan command completed. Its 7,704 HIA and 7,566 original-C calls remain planned inventory in that command's record.
- The first read-only native preflight passed in 12.065403567 seconds of captured wall time. It verified 182 staged source files (2,266,780 bytes), 43 qualified tool files (10,241,934 bytes), seven external tool identities, and a 101-file native source closure (1,280,781 bytes).
- The preflight observed zero new C/HIA compiler processes, static decoders, source-VM calls, unit tests, native target calls, target library loads, or guests. All source and qualified tool bytes remained unchanged.
- The 157-file retained source stage and qualified tools were copied from the complete Git-recovered original timeconv evidence. No old qualification was rerun.

The manifest records original filesystem modes. Git stores the text files as mode 100644. The complete input-materialization, contract, plan, and preflight requests, process records, stdout, and stderr are included without rewriting their contents.

## Source boundary

The public HIA entry receives one 32-byte read buffer, represented by a pointer and a length. It returns the full unsigned word. The original Linux C oracle retains a 32-byte, eight-byte-aligned struct pointer and a genuine C bool result. Invalid public lengths are rejected before loads.

The driver revision preserved in native-source-history.json tightens saved-report integer checks without changing target semantics. Earlier source drafts, independent reviews, exact transformations, and preparation receipts remain in that history.

HIA build, actual native campaign, and saved replay results have separate terminal evidence. This preflight record does not substitute planned counts for executed calls.

Default runtime adoption remains false and full Linux acceptance remains HOLD.
