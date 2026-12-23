# Clocksource limits: exact remote native acceptance at 4f0725a2

The supplied-value `clocksource_limits` component passed compilation, static
admission, guarded native calls and saved-data replay at
[`4f0725a24f54779911b9e52379094f8e1525ed87`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/4f0725a24f54779911b9e52379094f8e1525ed87).
The [time workflow](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/51392743085)
completed all 17 jobs successfully, including 16 component jobs and readonly-alias.
The limits job is
[`158791370814`](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/51392743085/job/158791370814);
its original API records, complete log and artifact are preserved here.

## Actual native result

| Item | Measured result |
| --- | --- |
| Original limits source controls | 26 passed; 4,910 vectors; 28 actual source reads |
| Shared source controls | 130 passed; 196 fixed inputs |
| Fixed-tool restoration | 455 members checked; zero new bootstraps |
| Build source closure | 99 exact files |
| Subject compiles | Two byte-identical 7,608-byte objects |
| Linked library | 18,416 bytes; three exports; no undefined symbols |
| Complete executable text | 5,721 bytes, unchanged through linking and loading |
| Maximum standalone stack | 15,568 bytes within the unchanged 65,536-byte limit |
| Native case count | 4,910 |
| Actual completed calls | 39,280 |
| Full root and guard bytes compared | 3,119,216 |
| Original journal records | 78,560 |
| Saved-data rechecks | 39,280; zero new compilers, decoders, loads or calls |

The two scalar entries account for 264 maximum-adjustment calls and 1,672
maximum-raw-delta calls. Their 1,936 repetitions do not earn buffer-alignment
coverage. The mutable-view entry accounts for 37,344 calls at offsets zero
through seven, preserving the complete output/root/guard observations.
Its standalone stack requirement is 15,568 bytes; the two scalar entries require
10,288 and 6,640 bytes respectively.

The shared source suite's synthetic observations remain attributed to that
source campaign. The actual native observations and begin/end journal are
separate original files in the retained CI artifact. Original JSON/JSONL bytes,
including full-width integer values, are preserved without numeric reserialization.

## Original artifact and readback

`original-artifact.zip` is GitHub artifact `17689385978`,
`linux-time64-clocksource_limits-v1-51392743085-1`, with 7,520,586 original bytes.

- SHA-256: `344e93d5c2ec272c2b1e96fe1014e9c11f44da73261b3a36e358d92549262ca0`.
- Git blob: `5058f9fd0e7d147f28dfd6b13658ed7d420d87f1`.
- Complete inventory: 415 regular members and 149,590,424 payload bytes.
- Largest member: 26,125,688 bytes, below the 32 MiB per-member read bound.

The original central-directory index and complete-member readback preserve every
member name, byte count, original ZIP attributes, CRC, SHA-256 and Git identity.
The entire ZIP was read with a stable file version and its Git identity checked
on upload. All 99 archived build input identities match the accepted source
candidate. ZIP mode attributes are retained as received; the original build
reports separately record the modes observed during execution.

The standard-library readback job `1a2a3fe0ba2-d253-14a6a` completed with exit
zero and complete 364-byte stdout / empty stderr. It checked every member and
kept the original ZIP and index unchanged. The seven reports under
`original-reports/` are byte-for-byte copies of their original ZIP members.
No project module, model, compiler, decoder, loader or subject was executed
during this readback. The transfer URL, download request and private transfer
job are excluded from the published material.

## Independent complete-data review

The [independent reader and full reviewer capsule](../ci-4f-readback-r1/README.md)
now also pass against this exact original artifact. Root compared the two
independent indices for all 415 members: every byte count, SHA-256, Git identity,
CRC and original ZIP mode agrees. All 99 source records also agree with the
fixed candidate. The independent reader matches every native return and all
78,560 journal events to the retained source and synthetic records, checks all
three ABI/export records and complete guards, and confirms the original saved
rechecks without new calls. Its initial failed single-record gate-header
assumption and the exact two-edit R2 correction remain available with complete
original process records. The review adds no native execution or count credit.

## Same-candidate regression

The separate
[elapsed workflow](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/51392746262)
also completed successfully at this exact source commit. Its original full log
records 10 source controls, 23 native-support controls, fixed-tool restoration,
the three-object build, 50,118 actual calls and 50,118 saved rechecks. Its original
run/jobs/artifact metadata and complete log are retained here. Its ZIP is not
duplicated in this directory.

## Remaining kernel integration

This accepts the ordinary supplied-value limits component at the exact recorded
candidate. Hardware counter access, clocksource ownership, timekeeper state
updates, clock-event delivery and actual syscall behavior retain their separate
whole-kernel acceptance requirements. The complete-image and full-Linux gates
remain open.
