# ppoll zero-timeout production dispatcher: literal fixture preparation

## Checkpoint

This checkpoint adds a literal production-dispatch case catalog and 20 file-only contract methods. Their first Python execution and all production HIA execution remain pending. The existing standalone ppoll campaign is a separate completed result: 222 returned HIA calls, including its retained-state and deliberately incorrect-module controls, with the saved artifacts published under native-x86-vfs-ppoll-zero-v1-20261230/native-r1.

The production source pair remains a separately retained proposal. The shared router and builder are not installed by this fixture checkpoint.

| Input | Exact Git blob |
|---|---|
| Existing poll production case catalog | b2220fda5f0434cc0d444c54c5433d86861d8243 |
| Poll-only production router | 0995ecdad841107b4f1ab7f003ea6b360c37a9ac |
| ppoll production router proposal | 8454196873c5ff8081a6eb5e80eb54250e58f681 |
| ppoll production builder proposal | f734049295ac5c9009c27df86f09e6935e243fe8 |
| Qualified standalone ppoll leaf source | f342712a6d1b67f8285f48bbf17809b6d6ff59da |

The root text comparison reconstructs the proposed router exactly from the fixed poll router, the one dispatch-branch replacement, and the appended ppoll entry. Every preexisting function except the dispatch entry remains byte-identical. The appended entry and its ten shared helpers match the standalone leaf after the explicit ppoll0_ to poll0_ helper-name substitution. The builder change is the exact declared supported-syscall and scope-metadata replacement. These are source-byte results.

## Planned fixture inventory

| Group | Declared candidate calls |
|---|---:|
| All prior poll production fixtures, preserved in full | 85 |
| New ppoll route recipes across all four admitted arenas | 112 |
| Adjacent syscall numbers 270 and 272 across all four arenas | 8 |
| Invalid outer ownership shapes for syscall 271 | 6 |
| Candidate total | 211 |
| Separate poll-only-router suppression control | 1 |

The 30 new matrix recipes each use arena lengths 4192, 33264, 33272 and 33288. Valid complete owners have lengths 224 for the request and 9024 for state. The router borrows the first 128 request bytes, 4096 user bytes and 8992 state bytes. Every byte outside those borrowed regions is retained in the expected output.

The six outer-shape fixtures separately reject request lengths 128/223, arena lengths 4096/4193 and state lengths 8992/9023. Their complete request bytes remain unchanged because admission fails before syscall-number normalization.

The existing 85 fixtures are copied from the fixed predecessor catalog without converting their expected returns or memory. The former original-router nr7 control is not inserted into this new plan. The new baseline is the poll-only router, so its independently counted control uses a valid nr271 input: the proposed router expects one ready descriptor, while the poll-only router expects the complete unsigned64 representation of ENOSYS and preserves the pollfd revents bytes.

## Literal expected behavior

Each recipe supplies exact input patches, exact output patches and a complete unsigned64 return. No HIA execution, model evaluator, standalone driver result or original-C result generates these expectations.

The frozen request ABI records the syscall number at byte 0, pollfd pointer at 24, nfds at 32, timeout pointer at 40, R8/sigsetsize at 48 and R10/signal-mask pointer at 64. The first fixture draft mistakenly wrote sigsetsize at byte 72. The source correction moves exactly 36 input patches and one contract read to byte 48; both first drafts and the original incomplete review are retained. The final reviewed catalog therefore exercises the actual captured size field.

The new matrix exercises:

- Syscall-number normalization, including nonzero upper 32 bits and both adjacent unsupported numbers.
- Unsigned32 nfds conversion, including 2^32 mapping to zero and 2^32+1 mapping to one.
- Null signal masks with zero and all-one sigsetsize values.
- Distinct last-complete-pollfd and last-complete-timespec boundaries.
- Timeout pointer faults before empty-count handling and before the nonnull-mask domain check.
- Negative seconds, negative nanoseconds and the one-billion-nanosecond boundary.
- Explicit domain refusals for null or positive timeouts, nonnull signal masks and more than 512 pollfd records.
- Pollfd pointer and span failures before state admission.
- Full state admission before revents publication, including a negative descriptor with an invalid state graph.
- Readiness mask 0x145, negative descriptors, closed descriptors, zero requested events and out-of-table descriptors.
- Six independent records with expected revents [0, 32, 325, 0, 32, 4] and ready count four.

All new matrix fixtures use nonnegative low32 syscall numbers. Their admitted requests therefore clear bytes 4 through 7; the six outer-shape refusals preserve the entire request. All other request bytes are unchanged by the proposed ppoll path. State remains byte-identical. User changes are confined to the exact revents byte pairs stated by each literal recipe.

The current ppoll entry implements the zero-timespec, null-signal-mask, bounded single-user-page domain recorded by its existing source lock and metadata. The ENOSYS results above express this retained implementation domain; they do not claim Linux's general blocking, signal-mask or resource-limit behavior.

## Transport and execution integration

The catalog exposes cases(), baseline_control_case() and plan(include_baseline_control=True). It uses the same complete-owner row shape as x86_vfs_poll_zero_v1_dispatch_adapter.py. That adapter's generic allocation, six-word argument and saved-row checks can consume a selected case without changing its fixed 85-case plan or monkeypatching module globals.

The new plan uses group/variant candidate for the 211 proposed-router cases. Its final control uses group poll-only-router-control and variant poll-only-baseline. Any future driver must bind these names to the corresponding fixed raw objects, linked text, ABI exports and actual loaded library. Merely calling the standalone ppoll leaf does not exercise this production entry.

The first execution must freeze the entire source/tool closure before import, record the actual process and per-call outcomes, and retain all failures. The 20 new contract methods are a preparatory gate. They do not grant native, guest or default-runtime credit.

The new router needs its own decoded stack bound and an explicit context substitution check after compilation. The earlier poll router's 90640-byte host margin cannot be silently reused as the new ppoll bound. Actual stack-headroom admission must occur at each new target-entry RSP with the exact selected bound. New loaded-image integration and actual guest/default qualification remain subsequent work.

## Current evidence state

- Source fixture definitions and source text preservation: prepared and independently reviewable.
- Twenty new contract methods: written, not executed in this checkpoint.
- New production compiler, linker, decoder, target or guest observations: none recorded.
- Shared production router/builder installation and default runtime adoption: pending.
- Full Linux rewrite acceptance: open.
