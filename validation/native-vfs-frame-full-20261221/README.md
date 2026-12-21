# Complete ordinary-frame native requalification

This checkpoint records a completed six-phase **7,004-call** run of the
qualified ordinary syscall frame. It is not a privileged owned-usercopy run.

| Phase | Actual calls |
| --- | ---: |
| Base frame | 146 |
| Process | 151 |
| fstat | 200 |
| Path stat | 372 |
| newfstatat | 5,374 |
| getcwd | 761 |
| Total | 7,004 |

All calls compare complete raw-frame, user and context roots against predictions
frozen before execution, plus all six canaries. The observations cover
125,811,936 complete-root bytes, 1,344,768 canary bytes and 14,008 ordered trace
events. The final result is 7,004 validated calls. The getcwd rows are the same
761-case family already qualified independently; they are not added twice.

## Binding repair

The old frame oracle still predicted an unsupported result for a now-supported
absolute-root newfstatat path. The replacement pins the current complete
standalone oracle and projects only applicable component fixtures through the
frame contract. It retains 5,278 mapped fixtures plus 96 frame-specific ones.
Exact-shape and wrong-number component-only cases cannot masquerade as frame
cases. Eighteen tests exercise the current pin, exclusion classification,
complete-root metadata and fail-closed mutation handling. No kernel result is
changed to fit the obsolete oracle.

An earlier 1,377-call attempt had validated 1,376 calls before that oracle
mismatch and never reached getcwd. Its original raw directory was lost at the
first ephemeral-environment reset; only the recorded terminal observation
remains. It receives no independent replay credit and is not substituted for
this newly retained campaign.

## Native execution and readback

The campaign reuses the previously qualified 32-object shared image and binds
the frame object plus all 31 retained dependencies. It rechecks the 32-object
final-text call-site mapping, 70 ABI records and 47 external relocations.
No new compilation, native-prelink gate or linking is credited to this run.
The complete loaded text is unchanged after execution.

The archive freezes 598 repository inputs, the exact campaign source, preflight
fixtures, compiler/linker provenance, complete input/output root traces, canary
observations and failure logs. Its first runner attempt is retained: platform
description collection tried to launch a subprocess rejected by the execution
guard before any native call. The repaired runner only changes that description
collection. The second runner completes the reported 7,004 calls.

A separate guarded readback regenerates the frozen fixtures and checks every
recorded root, canary and object-to-text binding. It makes zero native calls,
native loads or subprocess calls. It shares the declared oracle and is not an
independent semantic proof or a whole-language result.

## Durable evidence

The owner-access Library artifacts are:

- [heptakernel-full-frame-native-7004-1baf-r1.tar.gz](https://chatgpt.com/library?file_id=libfile_fde3_f-4543d2ccf4c8819185f2b4c849b5b8c6_8da960a3c0b48191a74898256d846263&account_id=personal)
- [heptakernel-full-frame-native-7004-1baf-r1.archive-receipt.json](https://chatgpt.com/library?file_id=libfile_fde3_f-af84cc8cbfe0819194bde5bd471d5be7_8da960a3c0b48191a74898256d846263&account_id=personal)

The 257,361,480-byte archive has SHA-256
`9d95c71f27261737e5953e0759435e80fa7a618b3db2f68af294e205adc8341a`.
All 653 member bytes were read back before upload. The original receipt is
retained unchanged beside this document. Those Library links require the
artifact owner's access; they are not public download endpoints. Recovered
receipt paths record historical locations, not live filesystem availability.

There are zero candidate owned-copy calls, privileged calls or guest boots in
this ordinary campaign. Mutable cwd, default integration and full Linux
acceptance remain separate obligations; **HOLD** is unchanged.
