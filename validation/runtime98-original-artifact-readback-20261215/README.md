# Fixed runtime98 original-artifact readback: actual PASS

The read-only diagnostic at source `eafdc2e0c435fc327da6d5f39eda0612d9233232`
completed successfully in [run 49450336629](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49450336629),
attempt 1, [job 152221920219](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49450336629/job/152221920219).
The job ran from 2026-12-15 02:52:14 to 02:53:49 UTC. Checkout, reader,
independent readback and complete-artifact upload all succeeded.

This result establishes custody and the recorded contents of an existing
failed run. It does not rerun or qualify runtime98. Original source
`4ae54efdf34ccb95401f1f1810d31331fe3efb00`,
run `49393941323`, attempt 1, job `152113473475` remains **FAIL**:
aggregate step 30 failed, and positional-provider step 31 and final coordinated
receipt step 32 were skipped.

## Actual archived data

- Original artifact `16834766119`: **1,778,159,362 bytes**,
  SHA256 `373ac8142b4a4ac8d372db8d4eba0376bbd7929e78c2df67a856de1686261172`.
- **94,876 members**, all files, totaling **9,155,772,738 expanded bytes**,
  streamed with every member's CRC32 and SHA256 checked.
- Original runtime report: **35,658,974 bytes**,
  SHA256 `5fdd8c62cb96e92f0149de12cc8f34dcad45dee5a5c3461864f0cb06e33f9e04`,
  original status `BUILT`.
- **486 original source inputs** matched saved bytes and original 4ae Git blobs.
- **19,283 original runtime-manifest files** matched the full ZIP inventory.
- All **98 original native object paths** were unique, manifest-covered and
  matched the corresponding original `native.object_sha256` entry in order.
  The report's 27 top-level call sites are static bindings, not a new
  executed-call count.
- **511 selected members / 64,598,000 bytes** were retained and re-read from
  both the ZIP and saved copies.
- The diagnostic's output manifest contains **538 files**, is **133,117 bytes**,
  and has SHA256 `36e5f01c3a5802a78bc77cf6eea938f60cf5c0cada0166855a0d5c6a78ca6aaa`.
  The manifest and final report themselves are excluded from that file count
  by the reader's explicit inventory rule.

## Failure target now bound to original bytes

The original report records `native_call_binding.stop_report.target_symbol`
as **`native_disk_init_stop_start`**. Its underlying provider remains
**`native_disk_init_stop_report`**. The old direct-provider target assertion
therefore does not match this image.

Both archived original ELFs contain the same five call-site bytes
`e837142200` at address `0x101017`, returning at `0x10101c` and targeting
`0x322453`. These were read as inert section bytes and checked against the
original recorded binding. No object or executable was loaded or run.

The separate original stop-start binding report was retained with status PASS.
The missing `disk-init-stop-paths/report.json` and
`disk-init-coordination-summary/report.json` were confirmed absent. A
successful binding report is not completion of the failed stop-path campaign.

## Preserved original static proofs

| Original proof | Maximum bytes | Required bytes | Reservation |
| --- | ---: | ---: | ---: |
| Boot | 20,416 | 65,344 | 65,536 |
| Fault | 3,984 | 16,048 | 16,384 |
| Syscall exit | 55,984 | 172,048 | 262,144 |

All three complete proof objects were retained. The diagnostic did not
recompute them. Their recorded rule remains three times the reported maximum
plus 4,096 bytes. None is a substitute for the skipped final runtime gates.

## Exact retained evidence

`job.log` is the complete 90,816-byte original API log,
SHA256 `f8906ea0d5a761e95df9db4932a6b5816dc04eef3ce4833a34e65f02fa9c55df`.
`ci-receipt.json` is the unique printed 12,349-byte receipt with only
GitHub timestamp prefixes removed, SHA256
`e40f956389e02c5ff2178fe8427f563762496e30e29f3fd846f0b3a94a1cd21e`.
`receipt-origin.json` records its exact log-line interval and identities.

The complete new readback artifact is
[16838245771](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49450336629/artifacts/16838245771):
**1,912,843,732 bytes**, SHA256
`8509706d00e40f93c573204839ba8b8e87dda28a0a4492bfb1345581c1825cbb`.
Both the original API metadata and upload log report this exact ID, size and
digest. It retains the complete original ZIP, full member inventory, selected
raw report/ELFs/source snapshots, three full proofs, output inventory and
readback outputs. The evidence collector did not independently download this
new 1.91 GB artifact; the reader and its independent workflow step performed
the documented original-data reads.

## Scope

New author, compiler, disassembler, native-subject, provider and guest counts
are all **zero**. Archived scripts were not imported, archived objects were
not loaded, and no original campaign or fault probe was rerun. The original
whole-job guest count remains unknown rather than being changed to zero.
Original build-tool identities are report metadata; absent historical
`/usr/bin` binaries were not claimed to have been re-read.

`runtime_qualified=false` and `full_linux_acceptance=HOLD` remain unchanged.
This evidence commit adds only JSON, Markdown and the original log; it changes
no source, test, workflow, compiler, lock, stack budget or Git ref.
