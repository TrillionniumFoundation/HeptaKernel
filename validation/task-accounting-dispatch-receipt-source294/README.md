# Dispatch receipt accounting: reviewed HIA source and independent byte model

This publication adds four HIA operations that retain a scheduling interval, observe a supplied raw decision and commit that interval once. Exact capture, observation and account replay avoids a second accounting event. Late EOI metadata can be attached without changing the committed owner.

The production implementation is HIA. The Python author produces deterministic HIA text; the separately authored Python byte model is validation material. This source snapshot does not make the complete kernel HIA-native or claim a real scheduler/EOI/clock integration.

## Implementation and contract

The four exports end in init, capture, observe and account. Their read roots are 256, 224, 112 and 64 bytes; each public record is 800 bytes and each private work root is 2216 bytes. All roots are full, live and mutually disjoint. The wrapper imports only the unchanged supplied-interval initializer and advance functions.

Source review covers all 48 functions and 178 blocks. It verifies OLD-leaf selection after SWITCH, strict phase-specific token/sequence equalities, zero-write replay paths, literal subview lifetimes and the complete-u64 provider success gate. Capture runs the provider privately and restores the committed owner before publishing the retained request. Observe never writes work. Account publishes one owner/token/stamp update after provider success.

Revision4 fixes the source-backed packed-owner precondition: both STAY and SWITCH require before < 18446744073709551584. A legal final SWITCH can produce after=MAX, and that committed result and its exact replays remain valid. The separate terminal ready-state word is not carried by the receipt; actual decision provenance remains open.

## Actual source and model evidence

- Author generation and exact-byte check exited 0; -O and -OO were explicitly rejected.
- The source checker passed with 48 functions, 178 blocks, 56 loans and 56 ends, and a maximum of six parameter words. Its first failure was a checker opcode allowlist omission; the original failure and correction are retained.
- The independent abstract byte-model campaign completed 185 attempts, returns, raw records and verifications: 59 zero returns and 126 nonzero returns, 13 histories with 58 entries, 48 declared provider-fixture callbacks and 14 modeled accounting events.
- The model's 740 journal records and all raw states are present in the complete archive. Ten synthetic reply rows and eleven dependent rows are explicitly marked. Fixture private bytes do not qualify the real provider's private effects.
- Independent full-source review passed with no new semantic blocker. The reviewer executed no author, model, compiler, decoder, DSO or subject entry.

## Complete originals

The *.tar.xz.base64 files are complete single-line base64 transports plus one LF. Decode base64 to recover the exact archive bytes recorded in manifest.json. The corresponding indexes identify every raw member; no archive is a projection of a report.

| Archive | Archive members | Raw member bytes | Scope |
| --- | ---: | ---: | --- |
| author-source-evidence.tar.xz.base64 | 52 | 592391 | Three sources, generation/check results, first checker failure and corrected result |
| abstract-model-evidence.tar.xz.base64 | 30 | 6785828 | Independent source, all 185 model records, journal, original tool replies and contract revisions |
| peer-evidence.tar.xz.base64 | 32 | 717188 | Complete independent source review and original read/check evidence |
| historical-contract-v3-peer-evidence.tar.xz.base64 | 35 | 439937 | Original v3 boundary finding and pinned source basis, retained as historical evidence |

New full build, measured stack and ordinary native execution each have separate evidence packages. They are not inferred from the author or abstract model. The frozen ABI/doc qualification fields describe their source-snapshot stage.

## Remaining work

Real scheduler receipt production, trusted time/calibration and task/CPU identity, IRQ/capture-point policy, unresolved-outcome recovery, non-CPU event serialization, real lifecycle and Linux syscall integration remain open. Full Linux acceptance is HOLD and full_rewrite_complete is false.

The parent is 92bff3ef80185d56d08bb32adb5058aa1a83afdf. Only this reviewed candidate branch is updated; the source/evidence additions do not change the pinned providers, compiler policies or syscall routing.
