# Normalized-open runtime: four fresh guest boots

The explicit 101-object candidate passed four PC/Q35 boots and 126 real syscall
returns on 2026-12-21. This does not select the default runtime.
Full Linux acceptance remains **HOLD**.

| Fresh R2 observation | Result |
| --- | ---: |
| Boots / syscall returns | 4 / 126 |
| Owned open calls / legacy opens | 66 / 2 |
| Successful owned opens / refused owned opens | 24 / 42 |
| Pathname bytes / read-write bytes copied | 3,348 / 558 |
| Noncontiguous path transfers / short captures | 4 / 14 |
| Complete return-register bytes compared | 20,160 |
| Initial user frames / anonymous physical bytes compared | 98,304 / 49,152 |
| Complete VFS context / VM publication bytes compared | 54,848 / 51,840 |

The 2,518,992-byte kernel SHA256 is
`5a6d2f44ff70ef9a0d7e8628421a0f4acc464bbc730f2a5a962695f14bbf17dc`.
Only object index 3 differs from the complete runtime101 baseline. The other
100 complete objects, including the usercopy caller, are byte-identical.
The ordinary 32-object and owned 21-provider graphs share the same complete
open object, SHA256
`469a6cbad7fe1f659d8cc383cb4c7f3c51851ca8c3028e4530e633e6dfff9e3d`.
All original source, hash, ABI, shared-object, stack and runtime verifiers
remained active; no verifier function was replaced.

The [owned caller checkpoint](../owned-caller/README.md) contributes 298 fresh
host-native checks, counted separately. R1 is retained as a development
snapshot and its boots are not added to R2's qualification totals.

## Exact source snapshot

`source-map.json.gz` maps all **559 native** and **582 guest** source inputs
to Git blobs. Every input matches commit
`6d1c701cba1c61ce59b212154355ac1758b3a1c0` or one of the eleven candidate
additions; unmatched snapshots are zero. The already-published consumer fix
`30ae72dd33d6072a59bdbb755c60a700453508b1` was synchronized before R2,
with all 559 native input identities unchanged.

This is an as-run snapshot. It does not claim that later main commits have
identical observer files. Subsequent edits do not rewrite these receipts.
The trace archive includes the exact frozen source copies actually used.

## Complete evidence

`independent-report.json` contains counts, identities and archive digests.
The compressed candidate/runtime/guest reports retain their complete contents.
`guest-traces.tar.xz` contains the entire R2 output directory: normal disk
inputs, user programs, raw dumps, per-call expectations, observations, commands
and frozen source copies. Every archive member and compression stream was
reread and checked. The compressed kernel, normalized owner and unchanged
caller objects are included.

The qualified compiler profiles and complete 22,557-file native build remain
external retained artifacts at the paths named in the reports. This capsule
does not claim to bundle every native intermediate or compiler release.

```python
import gzip, json
sources = json.loads(gzip.decompress(open("source-map.json.gz", "rb").read()))
assert len(sources["native"]) == 559
assert len(sources["guest"]) == 582
assert sources["unmatched_snapshots"] == []
```

See [the runtime documentation](../../../docs/native-disk-init-open-normalized-runtime.md)
for reproduction. Qualification is limited to the declared flag profile and
bounded resident regular-file namespace. O_PATH, __O_TMPFILE, file creation,
directory traversal, symlinks and general Linux errno equivalence remain
outside the claim.
