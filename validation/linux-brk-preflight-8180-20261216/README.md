# brk early preflight: source and original compilation

The pure HIA component now preserves Linux's early ordering: reject a request
below the caller's authoritative minimum, then apply the unchanged unsigned
RLIMIT_DATA relation to the original byte request. Page alignment, same-page
handling and shrinking cannot precede that limit check. The internal u64
result is 0 or 1; it is not the syscall's returned break or a signed errno.

The six scalar parameters fit the existing released scalar-link profile.
The source has one function, five blocks, nine value instructions and five
terminators, with a longest source path of 12 instructions. The source author
and exact-byte check both passed. Independent review confirmed the parameter
reordering, wrapping arithmetic, strict finite-limit comparison and exhaustive
four-way decision partition against the pinned Linux sources.

Two actual empty-PATH compilations with the unchanged released compiler emitted
the same 1,928-byte object, SHA256
`46cc4efd32a54ef3f6f20634e69b56ab64ebf6620854080dd0f374ecfdbfeb22`.
Static linking retained every one of its 822 text bytes and 352 ABI bytes.
The report records 13 source inputs, 26 compiler files, three tools and 50 saved
artifacts with final reread. The helper is the unchanged shared compile
implementation plus a fixed, data-only component descriptor. The independent
review also checked the workflow's 13-file filters, shell/Python syntax,
clean source binding, whole compiler directory and final receipt handling.

The full local report is retained verbatim with its source identities. This
commit also introduces the independent CI workflow; no completed source-bound
CI run is claimed until its separate final receipt is collected.

Compilation and a static linker did run; no component entry, subject library,
guest, privileged operation or native prelink gate ran. The source is inactive
and does not modify the shared coordinator. Process ownership, synchronized
metadata capture, caller-selected min_brk, authoritative file-backed data
endpoints, later VMA/allocator decisions and real syscall integration remain
open. Existing address ceilings remain distinct from RLIMIT_DATA byte limits.
