# Kernel runtime candidates — 2026-12-27

**PENDING NATIVE QUALIFICATION.** The branch
`hia/kernel-runtime-candidates-20261227` saves follow-up implementation without
changing the default kernel selection or full-Linux acceptance.

| Candidate | Source state | Execution state |
| --- | --- | --- |
| Typed FD flags | 128-function owner, author, ABI and complete tests | Actual ai395 source check passed; seven-object graph terminal state unobserved |
| Typed close_range | 128-function owner plus 23-function provider; exact source-text inverses checked | Python author check, eight-object graph, all-export stack measurement and contracts pending |
| Aligned zero-area / PMM | Complete generator, independent cases, native runner and u32 support | HIA/ABI emission and native qualification pending |

The [dedicated workflow](../../.github/workflows/native-kernel-runtime-candidates-v1.yml)
runs on push to this branch and supports manual dispatch. It restores the original
pinned compilers and retains failures. Queued jobs are not execution evidence.

The flags graph retains 7 objects / 11 exports / 18 records / 7 relocations.
F_SETFD updates only the selected descriptor's CLOEXEC bit and canonical mirror.

The close-range graph has 8 objects / 12 exports / 20 records / 8 relocations
and 6,656 metadata bytes. Original borrow ranges, loan endings and typed refresh
are preserved. The existing pure classifier reduces the main number block
from seven bindings to five; fresh measured stack acceptance is still required.
Flags 0 and CLOEXEC are supported; UNSHARE remains explicitly unsupported.

The PMM borrower replaces only contiguous search, retaining original
request/reply/state shapes and complete metadata, reference, reserved-prefix,
tail and free-count checks. It uses ordinary process buffers.

## Recovery and qualification

The runtime controller returned `MCP request timed out`, including for
`host_list`. Local exec process creation failed. Unknown remote launches were
not replayed; the exact states are in each candidate's pending record.

- FD flags r1: ai395 `1a2b7bea37f-d253-3e13d`, compiler exit 2 at 129 functions.
- FD flags r2: ai395 `1a2b7bfff20-d253-3e17b`, source PASS; graph result unknown.
- u32 probe: ai395 `1a2b7bfff20-d253-3e17a`, terminal state unobserved.
- PMM emission: key `hk975-zero-area-author-compile-r1`, job ID not returned.
- Earlier close-range author install: key `hk975-root-typed-close-range-r2-author-install`, job ID not returned.

The superseded 153-function close-range draft was neither compiled nor executed.
The active source retains the original module-capacity and native stack policies.

Before promotion, require fresh compile/link/complete-text/stack checks and
native complete-buffer contracts. Run observation replay where implemented.
The close-range contracts runner currently has no independent observation
replay mode; it re-verifies the saved graph before and after native calls. No candidate
has been adopted by the default boot graph, and this branch adds zero accepted
native-call credit to the completed queue delivery.
