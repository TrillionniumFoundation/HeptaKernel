# Existing five-object pad/case strict preflight (HOLD)

This preflight retains the exact original caller, original other three providers, all original exports/imports and original link geometry in the previous pad/case validation. It substitutes only the already separately validated sequential-four memchr provider. Both legacy and candidate links in both orders reject a missing required provider and are reproduced. The unchanged strict stack decoder refuses the same opcode set in every case: cld, jae, jbe, rep. The two independent preflight reports are identical; no entry was called, no actual guard or cost test is claimed. The prior original pad/case semantic receipt is not replaced, and the original candidate and strict policy remain unchanged. No smaller replacement graph or new scope.

Replay: python tests/linux_pad_case_memchr_sequential4_preflight_v1.py --compiler /path/to/pinned/compiler --report /tmp/preflight.json
