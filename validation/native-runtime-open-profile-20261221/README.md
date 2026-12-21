# Runtime101 normalized-open profile: original consumers

This increment makes the already typed normalized-open owner selectable through the existing runtime Make targets. The original caller, guest workload and complete VFS frame consumer execute under one explicit provider selection, including their original input verification and final readback. The Make default in this snapshot remains `frozen-open`; `DISK_INIT_RUNTIME_PROFILE=normalized-open` selects the new profile.

## Fresh executions in this batch

| Existing target | Execution job | Result and scope |
| --- | --- | --- |
| `test-disk-init-owned-open-caller` | `1a29a3d8e2a-d253-59d2` | PASS: 270 native caller calls, 254 owner entries, 34,326,720 bytes compared across the complete frame, user and context roots. |
| `test-disk-init-owned-open-runtime` | `1a29a462f1b-d253-5a8a` | PASS: four PC/Q35 boots, 112 actual syscalls and completed returns, 50 owned-open calls, 2,228 pathname bytes and 558 native copied bytes. |
| `test-native-vfs-frame-bridge` | `1a29a56a43f-d253-5be1` | PASS: 7,004 resident native calls and 125,811,936 complete-root bytes; loaded native text and host oracle sources reread. |

Each successful target has an authoritative exit-zero execution record and a separate PASS selection receipt. All targets bind to the same newly built R2 report and image; the guest executes that image. The guest's original complete-memory oracle also checks 26 successful owned opens, 24 owned-open refusals, six noncontiguous/two-segment pathname transfers and 16 short captures. Each original guest source, tool, runtime input and disk is reread through the original verifier. The wrapper executes the original `main`, binds the component report roles to the selected runtime, restores the provider selection and performs its own complete final verification. The wrapper's `runtime_qualified=false` remains a scope field; the actual guest consumer independently records its bounded qualification as true.

The earlier specialized normalized-path/flag guest qualification, independent Linux comparisons, and historical frozen-open acceptance remain separately attributed. Their execution credit is not transferred into the three rows above. The flag profile remains mask 591363: O_PATH and tmpfile are unsupported. This is a bounded resident VFS/open profile, and full Linux acceptance remains HOLD.

## Source and object attribution

The as-run root is `/home/qq/heptakernel-2a79-20261221/open-default-promotion/source`. All 3,503 files were reread against Git base `9ca0cfe9c7569084b64c01a078721dae33ce9267` (tree `a897bf18f035ced94f80337933a5fb827a5904e6`) plus exactly eight additions or modifications. The 3,495 other base files match their recorded Git blobs. `as-run-source-map.json.gz` retains every path, size, SHA-256 and Git blob; `source-blobs.json` identifies the eight delivered adapter files.

Twelve owner, ABI, selection and caller inputs were additionally fetched from published commit `b03916e05baa4367f11e8390e89c21fbf4e06842` and compared byte-for-byte before the new build. Those exact bytes and bindings are in the build/control capsule. The source snapshot predates unrelated later main-branch work; the qualification is attributed to this explicit snapshot.

| Selected input | Exact identity |
| --- | --- |
| Normalized owner HIA | `88f72420ec33f773e7cded6e38d2d113aff892b3ab7226d208fd2c907ecf35f2` |
| Normalized owner object | `469a6cbad7fe1f659d8cc383cb4c7f3c51851ca8c3028e4530e633e6dfff9e3d` |
| Preserved caller HIA | `d337fb70fba459929177a57875348ac942e35961797d6044142676f8bfeb285e` |
| Preserved caller object | `3588df71bded023f2f7b497aaa6df87962b9009fc55473b51998b5f91fb3f569` |
| Guest32 image, 2,518,992 bytes | `5a6d2f44ff70ef9a0d7e8628421a0f4acc464bbc730f2a5a962695f14bbf17dc` |

Both the ordinary 32-object graph and the owned 21-object graph select the exact same open owner. The retained provider, ABI, caller source and original verifiers remain available with their existing strict bindings. Selection changes the independent frame provider metadata while retaining the caller bytes.

## Runtime cache and evidence

R2 was built and independently reread by job `1a29a23eea1-d253-5798`, exit 0 without cancellation or timeout. Its 101 native objects bind 559 source inputs. The exact immutable revision is:

`/home/qq/heptakernel-2a79-20261221/open-default-promotion/runtime-cache-r2/revisions/20261221T194616Z-11341f407200/build`

The outer profile report is 23,979 bytes, SHA-256 `7699bfe486179d069836db67c5a41bd9e6bb2b904205cb39d799991ceaabefab`. The inner `runtime/report.json` is 39,946,786 bytes, SHA-256 `948b542df5a11432a3e3776a9f3c20443d675913f7c948e9ec56792b92276018`. The retained baseline report is the exact `frame-main43056/runtime-r1/report.json`, SHA-256 `4b009f18e9f1b743aaa2bd7c56695fe0c6f41e2dc08cc3f2784c83b95179c398`.

The complete produced runtime archive contains 22,554 regular files and 1,300,649,503 original bytes. Every member was decompressed, checked against its retained identity and compared to the original file. Its 110,168,924 compressed bytes have SHA-256 `3bd78c271c4d8c90bb68dd3a1961da231a35c2574c6a84c7bb9782508437c5d6`. It is delivered as 53 ordered parts under `build-r2/runtime-parts/`; `build-r2/archive-parts.json` records each exact size, SHA-256 and Git blob. Concatenation in that index order reconstructs the archive. Archive paths are relative to the recorded inner `runtime` directory. `runtime-members.json.gz` authenticates every member. The outer profile report is delivered separately.

The archive covers produced runtime files. Its original report still requires the externally pinned toolchains, retained baseline and source closure. Those requirements remain enforced by the original validators. Restoring archived bytes does not grant execution credit or permit changing a surviving receipt.

The earlier R1 cache attempt and its later missing-report failure remain intact. The declared artifact-manifest members matched, but an additional required report was missing; that was not accepted as complete dependency closure. No exact copy was found and the original missing receipt was not replaced with a different report. The current R2 is a new revision. The disappearance cause remains unknown. Build and failure records, the limited deletion-path code audit, and the exact-copy searches are retained in `build-and-controls-r1/complete-build-and-control-evidence.tar.xz`.

| Capsule | Members | Original bytes | Scope |
| --- | ---: | ---: | --- |
| Build and controls | 80 | 11,616,919 | Original build commands/status, full reports, source maps, preflights, report-abbreviation regression and R1 failure history. |
| Original caller | 252 | 4,185,752 | Native linked subject, complete trace, input source copies and authoritative execution/selection records. |
| Original guest | 1,274 | 88,586,998 | Four complete PC/Q35 case trees, disks, QMP/memory observations, original sources and execution/selection records. |
| Complete VFS frame core | 251 | 6,448,755 | Original reports, source inputs and execution/selection records; the full trace is delivered separately. |

The frame core archive and its separately delivered trace together preserve all 230 original consumer files (113,532,567 bytes). Its fresh trace has 504,312,426 raw bytes in 7,004 lines, byte-for-byte equal to the already published retained-frame raw data. Nineteen immutable XZ data blobs are therefore shared. This run has its own gzip header and original gzip SHA-256 `c420519ea79be065203d4560430159e422ce7f93a82ac922e3eb21bcd5e0740b`. An independent invocation of the unchanged `restore_trace.py` reconstructed all 107,163,005 bytes and compared them directly to this run's original gzip. `frame-r1/trace/trace-restoration-check.json` is the final PASS record; `trace-encoding.json` preserves the READY input configuration used for that successful reconstruction. These shared data bytes carry no prior execution credit. All fresh subject claims derive from the three execution jobs above.

Each capsule has an `artifact-members.json` mapping every member to its actual original file, size and SHA-256. Packaging reads every member against that original and then rereads every original identity. Reports and selection receipts are also available directly. The caller target retains its existing bounded capture/transfer doubles; its selected caller, open owner and legacy adapter are the actual native objects. The PC/Q35 target executes the full disk-boot runtime. The frame target executes resident native code and grants no privilege-transition credit.

## Using the explicit profile

Keep the profile report and its inner runtime report together. For a preserved R2 source/runtime closure, the existing Make entry points accept:

```sh
make test-disk-init-owned-open-caller \
  DISK_INIT_RUNTIME_PROFILE=normalized-open \
  DISK_INIT_RUNTIME_PROFILE_REPORT=/absolute/revision/build/report.json \
  DISK_INIT_RUNTIME_REPORT=/absolute/revision/build/runtime/report.json \
  DISK_INIT_OWNED_OPEN_CALLER_TEST_OUTPUT=/absolute/new-caller-output
```

The guest target is `test-disk-init-owned-open-runtime`, using `DISK_INIT_OWNED_OPEN_RUNTIME_TEST_OUTPUT`, the qualified QEMU wrapper and its recorded `QEMU_BINARY`. The frame target is `test-native-vfs-frame-bridge`, using `VFS_FRAME_BRIDGE_TEST_OUTPUT`. Use new output directories. The three original full command records are in the corresponding capsules. The R2 build/control capsule contains all thirteen original compiler paths and the exact baseline selection.

The cache builder publishes fresh immutable revisions and fully verifies a saved report before use. Report arguments are bound to their actual component roles; abbreviations such as `--native-rep` are refused before a consumer executes. The archived regression preserves the old run's five errors and the corrected 23-test PASS. The retained 78-test preflight is a separate earlier record. This batch qualifies the fresh build and saved-report consumer paths; it does not claim a new execution of the standalone cache-hit campaign.

The independent open-model facade preserves the retained plans and complete memory simulation, selecting only the open semantic model inside the same provider context. The original verifier functions are not replaced. The selector runs around the entire original consumer main and its final readback, then restores the frozen provider and frame metadata slots.
