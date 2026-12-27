# Native old-stack reclamation v2 evidence — 2026-12-26

**Accepted campaign: PASS. Full Linux acceptance: HOLD.**

The [scope and reproduction document](../../docs/native-x86-stack-reclaim-v2.md)
describes the actual four-page task stack, unchanged native restore/recycler
providers, admission before stack use, three real negative controls, and
remaining production prerequisites.

| Accepted measurement | Result |
| --- | --- |
| Pinned native compiler executions | 16: two providers, twice each, across four cases |
| Actual QEMU boots | 8: native and three mutations, each on PC and Q35 |
| Positive / negative-control boots | 2 / 6 |
| Native owner calls per positive guest | 52 |
| Old stack pages actually reused per positive guest | 4, totaling 16 KiB |
| Successful native recycle transitions per positive guest | 8, ending at free generation 7 |
| Isolated admission/evidence test methods | 25 PASS, zero skips, locally and on ai395 |
| Separate saved-report replay | PASS, zero new boots |
| Ordinary tools per full saved verification | 4 `cc` assemblies, 4 `ld` links, 4 `objcopy` conversions |
| HIA-provider compiler executions per saved verification | 0 |
| Original v5 task-stack reclamation / production adoption | Not claimed |
| General SMP grace period / full Linux rewrite | Open / HOLD |

The accepted execution root is
`/home/qq/hkdc873-owner-stack-v2-r5`. Its native providers, complete linked
images, actual commands, raw QMP records, CPU snapshots, physical image/BSS
dumps, per-machine receipts, compiler diagnostics, and source input closure
are retained in the archive.

## Exact artifacts

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| [`report.json`](report.json) | 278,947 | `7b2b78dc1a50f13fec63c9dcd889f0b19491436f2263df9f69b14988ae43a3f3` |
| [`native-stack-reclaim-v2-evidence.zip`](native-stack-reclaim-v2-evidence.zip) | 370,555 | `c6b2fde1b3c73ce5114e1412851336d6942e8753f2bded462920f88ae7ffc6f3` |

The archive has **162 members**, including `MANIFEST.json`, which binds the
length and SHA-256 of every other member. The plain report is byte-identical to
`build/report.json` inside the archive. The 15 campaign source inputs and
additional isolated test source match the checked-in files byte for byte.

`validation-receipt.json`, `unit.stderr` and `replay.stdout` retain the separate
25-method test result and saved replay. The unit receipt names its initial
evidence input archive; that earlier archive is a subset captured before the
unit/replay logs were added. The final archive retains the same campaign bytes
and all those added logs. Local tests against this final archive also pass all
25 methods without skipping.

The receipt explicitly records `ordinary_observer_replay_invocations` for
both the producer's final verification and the separate saved verification:
each has `cc=4`, `ld=4`, `objcopy=4`. The separate replay output also reports
those counts and zero new HIA compiler executions/guest boots. The isolated
tests use ordinary assembly and linking for their instruction/source controls;
they are not described as zero compiler activity.

| Independent process | Durable job on ai395 | Terminal result |
| --- | --- | --- |
| Fresh compiler/guest campaign and producer verification | `1a2b566ade0-d253-387fa` | Exit 0, complete durable output |
| Separate full saved-report verification | `1a2b5681279-d253-3883c` | Exit 0, complete durable output |
| Isolated instruction and evidence controls | `1a2b56890fe-d253-3885e` | Exit 0, 25 PASS, zero skips |

`diagnostics/r1-report.json`, `diagnostics/r2-report.json` and
`diagnostics/prior-attempts.json` preserve two rejected preparation attempts:
four compiler executions and zero boots in r1; four compiler executions and
one boot in r2. Both remain **FAIL** and add no accepted native reuse credit.
Their historical source/object/dump paths remain on ai395; the diagnostic
report copies alone are not a complete independent archive of those attempts.

The original r3 and r4 reports and verifiers remain unchanged on ai395. Copies
are included as `diagnostics/r3-report.json`, `diagnostics/r3-verifier.py`,
`diagnostics/r4-report.json` and `diagnostics/r4-verifier.py`. Their respective
`superseded-r3.json` and `superseded-r4.json` records describe the reproduced
saved-evidence gaps and repairs. Both earlier aggregates remain historically
`PASS`, but r5 supersedes them with strict QMP acknowledgements, exact compiler
and artifact roles, and reconstructed source-to-observer-to-image binding.
The fresh r5 campaign supplies the accepted eight boots.

## Verification commands

The following local command checks the archive/source identities, replays all
eight physical observations, and runs instruction/evidence corruption
controls. It does not launch guests:

```sh
python3 -I -S -B tests/test_x86_native_stack_reclaim_v2.py
```

The complete saved-report replay was also run as a separate process on ai395:

```sh
python3 -I -S -B \
  /home/qq/hkdc873-owner-stack-v2-r5/tests/test_x86_native_stack_reclaim_qemu_v2.py \
  --verify-report /home/qq/hkdc873-owner-stack-v2-r5/build/report.json
```

It returned `status=PASS`, `retained_guest_boots=8`, `new_guest_boots=0`,
`new_hia_compiler_executions=0`, `observer_reassemblies=4`, `guest_relinks=4`
and `elf_conversions=4`.
Replaying this command requires the recorded execution paths, compiler
qualification, QEMU capsule and tool identities. The archive-backed local
unit checks provide a separate, narrower replay without those runtime tools.

The QEMU executable is the pinned captured runtime binary with SHA-256
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
All captured runtime members and its loader/wrapper are checked. This is not a
claim of a newly signed runtime qualification.

The evidence applies only to the constructed one-BSP, IF0/PIC-masked,
no-DMA/NMI caller with no retained task-resume roots and a separate permanent
control stack. Production allocator adoption, original v5 task-stack release,
general SMP quiescence and full Linux acceptance remain open.
