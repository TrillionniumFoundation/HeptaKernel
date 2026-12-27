# Fresh wait4 image: native and retained owner-host execution

The frozen-source campaign at commit
`3df2ca643dc08356fdeb9d6f618336c9a7ddeb9b` completed the native wait4 host gate
and all seven retained owner-caller suites. Its original guest attempt remains
**FAIL** after 27 completed guests. These are separate qualification results;
this record does not promote the default image or claim full Linux acceptance.

## Actual native results

| Stage | Observed result |
| --- | --- |
| Compiler prerequisites | All 13 original compiler profiles rebuilt successfully |
| Original runtime | 554 fixed producer inputs, 101 native objects; fresh build and original verifiers passed |
| Wait4 frame | Two byte-identical native compilations and separate saved readback passed |
| New candidate | Original 101 objects preserved in order, one appended object at index 101, 102 linked objects |
| Complete candidate readback | Passed without changing the original producer verifier |
| Wait4 host oracle | 2,380 calls passed |
| Predecessor/candidate differential | 484 actual pairs passed |
| Total native host calls | 3,348 attempted and completed; includes both sides of the 484 differential pairs |
| Independent host saved readback | Passed; 3,348 observed calls, zero additional calls |

The separately executed owner-caller campaign used that same candidate image
and its actual `native_disk_init_wait4_nochild_frame` export at index 101.
The complete image verifier ran before and after the seven family workers.
An independent source mirror retained all 554 producer inputs and all 53
separately pinned original caller inputs.

| Original caller family | Completed scenarios | Actual index101 calls |
| --- | ---: | ---: |
| owned-open | 270 | 270 |
| owned-iovec | 325 | 325 |
| owned-piov | 387 | 387 |
| owned-piov2 | 1,372 | 1,372 |
| owned-fionread | 381 | 381 |
| owned-path | 102 | 102 |
| ioctl-cloexec | 522 | 734 |
| **Total** | **3,359** | **3,571** |

The original real owner objects and all original case assertions remained in
place. These suites use the original ordinary-array and bounded planning/copy
doubles; the owned-path suite uses its original controlled providers. They do
not execute the complete 102-object graph in a host process or establish real
physical transfer and syscall return. The ioctl suite reread the original
complete Linux host/PC/Q35 reference report; it did not create new Linux
reference observations.

A separate retained-record review checked all seven invocation ledgers:
sequential attempts, matching raw-u32 returns, complete original-scenario
verification events, and exactly 3,571 original PASS trace rows. It also reread
the complete campaign artifact inventory. This review added zero native calls
and did not rerun the original memory oracles from retained hashes. Live
original assertions and complete native/image verifier calls are recorded by
the original execution reports.

## Preserved guest failure

The original `r2` attempt completed 27 QEMU guests and 957 syscalls, including
all 212 wait4 calls in its seven wait4 cases. Case 28,
`disk_init_owned_open_runtime-pc-a`, launched but failed during observation.
The unchanged original open-profile selector rejected an ABI-path mismatch:
its producer frame helper came from the frozen baseline, while the additional
observer module came from the candidate checkout.

The original guest report remains `FAIL`. There is no complete 41-guest or
saved-guest-replay qualification in this record. The failing case report,
partial machine record, QMP journal, and original stderr are retained. A later
source-domain repair and any fresh guest execution have separate source
commits, output directories, and evidence; their results are not added to this
attempt.

## Files and byte identities

`receipt.json` binds the successful native/owner reports and the failed guest
attempt. `manifest.json` records the original path, size, SHA-256, and mode of
each retained report, command stream, ledger, trace, and selected failed-case
record. The report archive contains 365 members including that manifest.

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `receipt.json` | 8,977 | `250bca8cbd5e126af9562dd62f05bed7a9c05bfb3657dc38ac7f1d8ea219f1c3` |
| `manifest.json` | 112,597 | `b61a682949f8a6814e92959c36fcb741c41b9f774806d24b35f117da5bcc0b3d` |
| `report-evidence.tar.xz` | 1,606,152 | `b22da1c8edd2bc15a6c8eaa05ab812b134e4cc10937004ad1ec3860bf05d386b` |

`transport.json` records the lossless transport conversion of the original
7,835,775-byte gzip report archive, whose SHA-256 is
`8dfc04e2ccf0e4177bd16797b8f3e811a52aa2e832e52fbe76e034d5a58d48a5`.
Both compression formats decode to the same 49,459,200 tar bytes, SHA-256
`19451417d12d06b42038be3ef6b095bb23197dcfbf3116a00feab1908b94e1e1`.
Every archived member was reread against the complete manifest on the
execution host and again after local transfer. Original receipt paths and
report contents were preserved.

Two larger original-directory archives remain retained on `ai395`:

| Original directory archive | Bytes | Members | SHA-256 |
| --- | ---: | ---: | --- |
| `/home/qq/hkdc873-wait4-native-r2-retained/complete-attempt.tar.gz` | 257,207,460 | 45,829 | `b2775279cde972b8a63da77aba92eca1385e28e76c2c9b25a1f39be19ae9002e` |
| `/home/qq/hkdc873-wait4-owned-evidence-r1/full-evidence.tar.gz` | 15,805,360 | 3,870 | `46f1c693e682c3ff8cf8a74b4e1dad250a0c78dcc3290ef2ccc59d6ab918df9c` |

Their complete regular-file bytes, sizes, modes, internal links, and final
directory inventories passed readback. Restoration still requires the
recorded canonical source, compiler, image, and original Linux-reference
paths. Archiving does not add execution credit.

All reports retain `default_runtime_integrated=false` and
`full_linux_acceptance=HOLD`. The full original default test matrix, general
child scheduling/reaping, and a combined wait4/fault-controls image are
separate gates.
