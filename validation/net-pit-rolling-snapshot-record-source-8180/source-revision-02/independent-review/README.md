# Independent source review: rolling snapshot record lookup

The corrected source f28fe044790917cd995e9780cb7b23ea6aac8da9 has no remaining finding in this complete source/text review. It has not been compiled, interpreted or called.

The prior source reused one and zero across blocks. The fixed compiler authoring keeps a function-wide name/type table; the first entry block supplies definitions for signature parameters. This review independently reproduces the old duplicates and verifies 168 and 22 unique definitions in the corrected public and private functions. Four constant definitions and their uses change in three whole blocks; all other eleven blocks and the complete private helper remain identical. Both full forward and reverse relations match.

A new finite source-text reader checks all 142 assignments, 20 typed control edges and 19 private calls, including function-wide definitions, block-local uses, complete argument lists and declared effects. It makes one source-text observation and does not interpret HIA. Its original result is retained. A separate optional final-function text slice failed because it expected a following function marker; that diagnostic and the bounded EOF follow-up are retained without re-running the source reviewer.

The independent integer argument covers the whole admitted domain. Positive ordered epochs make both subtractions exact; quotient times positive capacity cannot exceed previous epoch. The resulting slot is below capacity<=512, so 128+224*slot is at most 114592, the full record end is at most 114816, and the last inspected metadata byte is at most 114655. The byte reader uses shifts 0 through 56 only and performs at most 152 loads with no stores. Seven additional exact-integer tuples illustrate retained/stale and high-u64 boundaries; the author's 94 examples were not re-executed.

The API requires an immutable complete 114816-byte snapshot. It checks selected record metadata and returns its relative offset; it does not read the 160-byte frame payload. Snapshot counters<=1048576 are deliberately distinct from native admission's strict bound. Terminal q==limit requires phase 3 and a zero loaded count; manual stopping below the limit preserves the ordinary loaded-count rule.

Compiler/link-view/readbuf ABI qualification, real caller adoption, immutable capture provenance, full native frames and hardware event correspondence remain open. No compiler, HIA function, old checker, device, guest or Git ref was invoked or modified.
