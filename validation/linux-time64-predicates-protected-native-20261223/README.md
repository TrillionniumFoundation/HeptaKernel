# Protected-page HIA time-predicate evidence — 2026-12-23

The retained recovery campaign passes nine actual HIA calls and one separate
actual protected-page fault control. All nine malformed-length calls return
encoded `EINVAL`, with every input backing page inaccessible before entry.
Six calls exercise equality and three exercise epoch detection. Fifteen
complete pages retain 122,880 before/after bytes without change.

The positive control performs a real byte read and exits through SIGSEGV
(`-11`), with zero HIA calls. The nine subject workers exit zero. All children
disable core dumps. Ten pure-data controls and both the direct and logged Make
saved replays pass. Saved replay performs zero new subject calls, library
loads, subprocesses, compilers, decoders or fault reads.

## Retained files

| File | Purpose |
| --- | --- |
| `native-report.json` | Exact original campaign report, including source/tool/build identities, all worker results and derived counts |
| `saved-replay-report.json` | Original strict saved readback |
| `make-replay-report.json` | Logged Make integration readback of the same original nine calls |
| `summary.json` | Worker handoff and exact scope/counters |
| `outage-history.json` | Earlier temporary evidence loss and recovery attribution |
| `archive-verification.json` | Original worker archive receipt |
| `manifest.json` | Parent reread of every archive member, complete bytes, SHA-256 and modes |
| `raw-evidence.tar.xz` | 335 original files, including 82 project inputs, 68 tool inputs and 103 build files |
| `integration-evidence.tar.xz` | 21 files containing Make commands, controls, replay, exact dry-run and workflow/source snapshots |

The raw archive is 9,357,620 bytes with SHA-256
`37cbbfe4d3f4520baa72405999f0c35d3e497e4061d20c2ab84e719c1b5eb3f5`.
The integration archive is 6,688 bytes with SHA-256
`1ca6374df9fb92f40b2f03599bc9f69ba9e2d1e3028bc9c02bb427acd2403281`.
The parent manifest records the exact total payload of all 335 raw members;
the original worker receipt's payload counter precedes its final handoff file.
Both receipts refer to the identical verified archive bytes.

## Build and replay binding

This successor reuses the exact predicates build published in
`validation/linux-calendar64-and-predicates-native-20261223/`. It retains the
original 4,256-byte HIA object, 13,928-byte linked library and all admission
records. No new HIA compiler or gate execution is credited to this campaign.

The shared native harness is frozen at SHA-256
`149c41b17dfa5d8a2671125c136852b645649ad5023c4d2891e67eab6ab9e5ba`.
Replay deliberately requires those exact project/tool bytes and original
absolute paths. The raw capsule is rooted at
`/workspace/scratch/1bc290c9ba72/heptakernel-work/predicates-protected-pending/`;
its retained build snapshots preserve the original report paths under
`/tmp/heptakernel-time64-next-native-r1/predicates-build/`.
Use a separate restoration tree for historical replay after changing the shared
harness. A fresh candidate uses the documented Make build/qualify/replay flow.

The executor restart erased the earlier `/tmp` originals. This capsule contains
the complete new recovery execution; unavailable earlier calls receive no
additional coverage. Every final source byte survived recovery unchanged.

## Scope

This campaign qualifies the declared view-length refusal before memory reads.
The malformed-memory caller is test-only. Linux usercopy, general kernel fault
recovery, concurrent unmapping, guest execution, default-runtime integration
and full Linux acceptance remain open. The source and integration details are
in [the component document](../../docs/native-linux-time64-predicates-protected-native.md).
