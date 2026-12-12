# Native CR3 reload checkpoint

The default image binds 48 native objects and 18 external native calls.
The original native CR3 source and kernel compiler are unchanged.

| Campaign | Actual observations | Result |
| --- | --- | --- |
| Default runtime | 12 PC/Q35 boots, 308 returning syscalls | PASS |
| Process/fstat | 6 PC/Q35 boots, 150 syscalls, 144 returns, 54 fstat calls | PASS |
| Same-root TLB | 20 PC/Q35 boots: 2 stale-translation refreshes, 16 refusals, 2 detected compiled skip-write controls | PASS |
| Default caller refusals | 4 PC/Q35 boots: stale-root and width refusals stop at phase 2 before device writes | PASS |

`evidence.tar.xz` retains the complete runtime revision and first three
campaigns. `artifact-index.json` maps every member to its original path, size
and SHA-256. `refusal-evidence.tar.xz` and `refusal-index.json` retain the
separate caller-refusal campaign. Every archive member was read back and
compared after compression. `summary.json` binds the archives. Compiler
binaries remain external inputs identified by existing locks and hashes.

The source authority is each retained report and its exact input copies.
The checkout base was `35ac95e835a7370e1f0f0e7854fe85cedcdfa185`; this evidence
qualifies candidate source bytes, rather than that unmodified base commit.
The same-root fixture is separate from the default image. Caller refusals
modify only the declared assembly operand and keep every native object
unchanged, while comparing full runtime state, page tables and untouched
device reservations. No new read-only-media run or remote CI conclusion is
claimed. General VM, PCID, global invalidation and SMP remain unqualified.
Full Linux acceptance remains **HOLD**.
