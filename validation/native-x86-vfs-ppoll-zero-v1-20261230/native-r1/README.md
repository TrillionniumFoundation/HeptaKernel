# ppoll(2), bounded zero-timeout form: first native qualification

**PASS for the standalone HIA component.** These are the first actual build, call, and saved-observation replay results for the frozen 93-file input closure. The earlier source/model stage is retained in commit `cd6468f2163d72e508b97b7da4d1ee03dd59c200`.

## Actual results

| Stage | Observed result |
| --- | --- |
| Source/tool freeze | 93 source files / 1,604,202 bytes; 43 qualified files and 3 external tools |
| Synthetic validation contracts | 28 methods passed |
| Native build | 51 attempted and completed compiler invocations; 17 prelinks; 17 modules |
| Correct module stack | Body bound 10,088 bytes; required stack 34,384 bytes under the unchanged 65,536-byte gate |
| Ordinary part | 110 ordinary calls, 9 retained-state calls, and 16 deliberately incorrect variants: 135 calls |
| Protected part | 87 calls, including 18 raw no-access calls and 5 positive boundary cases |
| Total native observations | 222 attempted and returned HIA calls; 8 retained-state transitions; 18 subject-library loads |
| Original C / guest execution | 0 original-C calls, 0 guest executions |
| Saved replay | All 222 observations replayed; all 106 changed-record/event controls rejected; 51 permitted static decoder processes |

The independent control cases deliberately compile incorrect implementations. Their 16 actual calls are counted as observed calls, and their incorrect behavior is detected. They are not counted as successful correct-module implementations.

## Fixed behavior

The component handles the bounded zero-timeout, null-signal-mask form of x86-64 syscall 271. It reads the complete signed 64-bit timespec fields before the signal-mask and descriptor-count decisions, including when nfds is zero. The timeout must be valid and exactly zero. A null mask ignores the supplied signal-set size. The descriptor count uses the syscall's low unsigned 32 bits, with at most 512 eight-byte pollfd records in the admitted 4,096-byte user view.

Negative descriptors produce no events; closed or invalid descriptors produce POLLNVAL; regular-file readiness is masked by the requested bits. Every occurrence contributes separately to the ready count. Full retained FD/OFD state is checked before revents are written. Unaligned and overlapping timespec/pollfd storage is covered, with the timeout read before publication and no timeout writeback.

The request and state owners are readonly, the user owner is mutable, all six physical arguments and full unsigned 64-bit returns are retained, and complete owner bytes/canaries/guard placements are checked. The protected child returned normally and its process group was cleaned up; its original 900-second bound is unchanged.

## Evidence and integration state

The exact five additional source files, original provider preimages, source deltas, independent reviews, manifests, actual reports, and this task's own operator receipts are retained here. The handoff file records every original phase identity and output digest. Complete original byte delivery is tracked separately.

This qualification retains the poll-only `0995ecda…/cca3b935…` prerequisite pair in its isolated input. It does not install the ppoll production candidate. Production router integration, default runtime adoption, and complete Linux acceptance remain open. The scope remains finite zero-timeout operation; timed waiting, signal delivery, RLIMIT semantics, and general concurrent faultable user access require their own implementation and qualification.
