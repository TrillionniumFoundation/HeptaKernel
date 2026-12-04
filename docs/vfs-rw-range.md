# Native numeric read/write range preflight (experimental HOLD)

An isolated HIA component for the numeric prefix of Linux 7.3.4
`rw_verify_area`. The baseline is commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`,
`fs/read_write.c` blob `ccaaa454dce0240a38c1cb0fa88896dd347b541f`.
The source has SHA-256
`3b0f4859b379dce907d3836354bbc1d1fd8af98b84189630125126021f343f23`.
This is separate from write-limit and llseek candidates; no production
lock or existing gate changes.

The request contains five little-endian u64 words: count, two's-complement
position, position-present boolean, unsigned-offset policy boolean, read/write
selector (0/1). Reply is three u64 words: wire status, numeric errno as signed
two's-complement, and **pending** permission-plan tag (0 none, 1 read, 2 write).
Wire status 1 means a short reply buffer (no output); 2 means malformed
request (zero remaining output fields). Numeric success with tag 1 or 2 is
not authorization: the caller must still perform real security_file_permission
and then fsnotify_file_area_perm, propagating either refusal. No live file
state, pointer validation, file locking, access_ok, LSM, fsnotify or syscall
dispatch is implemented by this component.

The original C helper and unsigned_offsets are extracted from the pinned full
source, with both SHA-256 and Git blob SHA-1 checked before independent host
compilation. Observing shims require correct ordered permission calls and
exact original position/count/mask. Both shims allow for this numeric test;
they do not represent a live security decision. The C compiler uses -fwrapv.
The native HIA compiler is the experimental exact Hepta #965 candidate, not
the production lock. It independently builds twice under empty PATH; undefined
symbols are forbidden and object/loaded text identities checked. Actual native
execution covers signed count, absent position, negative unsigned offsets,
wrap to zero and positive signed boundary. Local two independent directories
report identical 10,800 cases, 8 directed expectations, 44 malformed wire
requests, 24 short replies and four independently compiled semantic mutants
detected by the unchanged oracle; guard bytes verified.

Source/object/text SHA-256:
`752a1d7ae2afb2e5d0168569c90d704fdd6f2c45057e18a5980c4ae28034e55d` /
`8562ff02f3a462b168ebab6571b7efdfe9e3568bf1e73b4d691a4942e8109204` /
`57d86a67a25a28bc188d0e6e6459e9a7e3a6c1cc8f7d73269dd0fe67da80e033`.

Independent CI is required before qualification. No full Linux syscall or
gate credit; original 17 HOLD gates, 422 syscall obligations and historical
failures, post-IRET stale and original 3s/5s/60s budgets remain unchanged.
