# Full-scope check after standalone positional vectors

Actual `make full-acceptance` returns **2 / HOLD**. Source inventory and declared
evidence hashes have no structural, missing-file or hash problems. The exact
candidate has **1508 source inputs**, SHA-256
`2779ec01365cb3a2b8220f33e9096590aee8d587a627c87b09fb0a6ee81e8dee`. Its full inventory is retained separately.

All **17 full gates**, **347 source-family obligations** and **422 complete
syscall obligations** remain pending. The new bounded standalone work changes
only preadv295 and pwritev296 from NOT_IMPLEMENTED to IN_PROGRESS. The ledger
now has **22 IN_PROGRESS** and **400 NOT_IMPLEMENTED** syscall rows; none is
verified for its complete Linux scope, and these counts are not a completion
percentage. Full rewrite completion remains false.

The target inventory contains **312 HIA sources** and
**40 non-HIA target sources**. This mechanical snapshot is not
an independent whole-candidate qualification, guest execution, pinned-kernel
execution or remote CI success. Original command output, status, inventory
and hashes are retained.
