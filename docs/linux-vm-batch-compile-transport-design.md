# Batch original-compiler evidence transport: inactive design

**Status: design and saved-data analysis only.** This document does not create or modify a collector, workflow, compiler observer, model, validator, lock or active ref. No AST, fixture, model, compiler, linker, native subject, provider, library, guest or CI was executed for this analysis. The exact failed policy collector remains unchanged.

## Recommendation

The future batch compiler collector should use an explicitly frozen `artifact-only-v1` transport contract. It must preserve its complete sealed archive and every logical original in the uploaded artifact, while using the existing bounded log exporter only for the small original receipts, manifest and an explicit transport descriptor.

The compiler verdict and complete remote custody are distinct results. A successful original compiler observer remains a successful compiler observation. The new collector may report that an artifact has been prepared locally, but cannot claim that GitHub has uploaded it or that a later reader has recovered every byte. Those require separate observed upload/API and complete archive-readback evidence.

This is a new contract for a future batch source revision. It is not a fallback that converts the existing policy run from failure to success. Run50007013365 and its original failure reports remain failure history.

## Exact sources and existing evidence

| Evidence | Exact Git blob | Bytes |
|---|---|---:|
| Original policy collector | `f265aa5edd92bb43f6b7c61e78477c2d396cdbfa` | 92,376 |
| Executed original workflow | `1c1dbb9fd1d38c25bc0ef8a23c9d1cf0c369db8d` | 3,547 |
| Original job log | `520f9f4369d09b41c7a0c39e281ebe88429daff4` | 33,943 |
| Original export-failure receipt | `885a8565fa0aa27c2a0a7c0fcadcd57272c855d4` | 4,954 |
| Original pre-export parent receipt | `0fb5bbaeec3c23f62561e95e08380ae4f881ad96` | 118,162 |
| Original two-compiler observer receipt | `50d61374261d903edbdb2486cc2d02fa4040a519` | 79,558 |
| Original outer archive manifest | `ddd25b526f27f6422c0ef775a72df25b19c5de55` | 22,321 |
| Existing ZIP recovery report | `bcc6832a6a094b9f916c197a373c3a8432cd3242` | 143,549 |
| Existing inner archive readback report | `5dd5b7ff2bf42538e33e3681690e7a5cfb2fab42` | 66,453 |

The original code can be inspected at the exact executed commit: [collector f265](https://github.com/TrillionniumFoundation/HeptaKernel/blob/47b8e69a3a80c31c96f5b4aef069ccae96b6a700/tools/check_linux_vm_commit_policy_compile_ci.py) and [workflow](https://github.com/TrillionniumFoundation/HeptaKernel/blob/47b8e69a3a80c31c96f5b4aef069ccae96b6a700/.github/workflows/linux-vm-commit-policy-original-compile.yml). The supplied source blob and saved snapshots match those identities.

Official API bytes are separately pinned: run `62ca214de786b5ac42f653871892d700a7899270`, jobs `09ca09eb91ed3fe8d588cdd5f3f83aa018bc3499` and artifacts `5268e9abc0b3fe95d3eafcdff56cd2108774b98f`. They bind run50007013365, job154146894351 and source commit `47b8e69a3a80c31c96f5b4aef069ccae96b6a700`. The official job and run conclusions are failure; the artifact upload step succeeded.

The earlier failure package `9724501a41ee546e90fdb15133204bda7bf6ac34` / manifest `f7c0418e626abf78669a3880007afde5d9f2414c` correctly reported archive recovery pending at that point. The later recovery receipts add actual byte-readback evidence without rewriting that earlier observation or the failed CI verdict.

## Why the original log export must fail for these bytes

The original `export_plan` at lines542–550 first base64-encodes each whole named original, checks each encode/decode roundtrip, sums the encoded character lengths, and then requires the combined total to be at most `24 * 1024 * 1024`. It returns no plan on overflow. `publish_original_bytes` at lines552–562 is called only after this total check;4096-character chunks do not change the total limit.

The relevant `main` order is:

1. Run the exact bytes restorer once and the exact two-call observer once; verify the complete results and input snapshots.
2. Preserve203 original payload files, then the original parent receipt as the204th logical file.
3. Seal49 toolchain members,60 object members and20 model members into three complete nested archives.
4. Combine those six nested archive/manifest files with the75 direct originals into81 outer members. Read every original and archive member back against its initial identity and mode.
5. Save the outer gzip and manifest, then construct four named log exports: the gzip, outer manifest, parent receipt and original observer receipt.
6. Run the combined base64 limit check before emitting any FILE/PART marker.
7. On failure, the protected handler removes the unverified top-level `run/report.json`, saves `export-failure.json`, retains original child results and archives, and returns1.

The exact saved lengths make the failure deterministic:

| Named original | Original bytes | `4 × ceil(bytes / 3)` base64 characters |
|---|---:|---:|
| `evidence.tar.gz` | 23,095,907 | 30,794,544 |
| `archive-manifest.json` | 22,321 | 29,764 |
| `run/report.json` | 118,162 | 157,552 |
| `run/objects/report.json` | 79,558 | 106,080 |
| **Total** | **23,315,948** | **31,087,940** |
| Existing total limit | — | **25,165,824** |
| Excess | — | **5,922,116** |

The outer gzip alone exceeds the log cap by5,628,720 encoded characters. The three smaller originals together require293,396 characters. These are arithmetic on recorded byte lengths, not a new export or compression run. The original log contains zero final FILE/PART markers, consistent with the source order and exact failure message.

This is not a compiler rejection. The original observer receipt records exactly two original58c invocations, both with exit0, empty stderr, the exact HIA source on stdin and120-second individual timeouts. Their complete stdout files equal the same12,320-byte original object, Git `d1a94a94793f36511af734295a28a832e2d574a0`. No linker, VM compiler, source model, native subject, provider, library or guest was invoked. The old parent still failed under its required whole-log transport contract.

## What was preserved and why a sealed archive matters

The original artifact API and log bind artifact17095656114. The complete ZIP was later recovered and its69,277,655 bytes matched SHA256 `9331cb3c9930be04a33ba331f729cea05606c22016645a30a2c807a4ba89b6ae`. The recovery report records285 regular ZIP members totaling104,043,090 uncompressed bytes.

The inner readback report records all81 outer members and each49/60/20 nested member, with original names, bytes and modes. The authoritative outer gzip is23,095,907 bytes, SHA256 `dfde89cfb8cc74e777e9def6d710aec714b8c35c41f5a1796283ff26a80636a9`; its tar is30,607,360 bytes. The three nested gzips are:

| Group | Original members | Gzip bytes |
|---|---:|---:|
| Toolchains | 49 | 1,901,512 |
| Objects | 60 | 1,946,877 |
| Source model | 20 | 1,538,724 |

The ZIP also contains expanded raw and packet copies. Those duplicates are not the authoritative completeness mechanism. The direct expanded ZIP listing lacks `inputs/.github/workflows/linux-vm-commit-policy-original-compile.yml` in both corresponding copied trees; the whole81-member tar retains that exact3,547-byte source and its mode. Thus, using only a successful recursive directory upload or a visible ZIP listing would be insufficient. The sealed tar plus nested manifests recovers the complete logical originals, including hidden paths and the executable compiler-copy mode.

For this design review, the complete selected source, logs and JSON reports were fetched as exact Git blobs. Their member inventories and arithmetic were compared. The large ZIP/gzip binaries were not downloaded or decompressed again here. Actual ZIP and inner byte-readback statements are attributed to the original preserved recovery receipts above.

## New transport contract

The future source must declare the transport before starting its original compiler observer. It should use a source-pinned constant or frozen contract field, not a runtime environment switch that silently weakens an old run's requirements:

`TRANSPORT_MODE = "artifact-only-v1"`

The batch component's original compiler qualification is unchanged. The observer must still use the exact original58c compiler twice,120 seconds per invocation, original empty PATH and LC_ALL, full source/object/metadata/stream readback, original source-model and independent saved-data prerequisites, and the original toolchain lock and profile. It must not call the model again. No new compiler, bootstrap, validator, effect allowance or subject entry is introduced.

The existing archive limits remain:

- 96 regular files per archive/inventory layer.
- 64 MiB maximum individual original member/compressed archive.
- 128 MiB maximum archive/logical payload bytes as currently checked.
- 24 MiB combined base64 characters for the files deliberately selected for log export.

The policy81/204 counts are observations of this policy run. A future batch collector must derive its exact member totals from its separately reviewed batch inputs and original observer output. It must not copy those policy counts as if they were batch observations.

### Three explicit evidence states

| State | Required evidence | What it does not claim |
|---|---|---|
| Original compiler observation PASS | Unchanged original observer result and all existing tests/readbacks | Successful remote transport |
| `ARTIFACT_ONLY_PREPARED` | Complete original outputs sealed locally; final whole-byte rereads; small selected log export completed under the original cap | Artifact upload or external full recovery |
| Remote custody complete | Successful pinned upload, official run/job/artifact identity, complete downloaded ZIP digest, complete outer/nested member and mode verification | New model/native qualification |

The new parent schema must explicitly separate compiler-check status from transport scope. An existing `status: PASS` child receipt remains raw and unchanged. A parent observation serialized before upload must say that its scope is local original-compiler checks and byte preservation, with remote custody pending. The final collector console result should name `ARTIFACT_ONLY_PREPARED` rather than claim end-to-end CI custody.

The later acceptance gate requires the upload and external readback. A prepared receipt alone is not enough. A failed upload, missing artifact, digest mismatch, missing member or changed mode leaves custody unqualified. This does not request another compilation; it requests recovery of the already produced artifact when recovery remains possible.

### Small mandatory log export set

The new log set should contain the exact bytes of:

1. The outer `archive-manifest.json`.
2. The original new parent/local-compiler receipt.
3. The original observer `report.json`.
4. A compact new `transport.json` descriptor.

The whole gzip is explicitly artifact-only. Nothing is truncated, reserialized or partially exported as if complete. `export_plan` and `publish_original_bytes` can remain byte-identical; the caller supplies the declared smaller set. The combined cap still applies to all four selected exports before the first marker. If even these selected originals exceed the cap, the new attempt still fails and retains its artifact; the cap is not bypassed.

The descriptor binds archive length/SHA256/Git blob, exact manifest identity, parent identity, observer identity, source commit and transport mode. It lists the exact names present in the log set and states that the full gzip is absent from logs but mandatory in the artifact. It records `remote_custody_complete=false`. It does not invent a future artifact ID or upload ZIP digest, which are not available before the upload step.

Keep the descriptor outside the sealed archive it identifies, avoiding a self-hash cycle. It is saved through the same checked-write function, reread before logging and finally reread with the original archive/manifest/receipts. The artifact upload must include that descriptor, so its later ZIP identity closes the transport declaration.

## Minimal source-diff sketch

The following is an inactive design sketch, not a runnable collector or patch applied to f265. Batch-specific source and qualification adaptation is a separate review. The transport change itself is confined to a fixed declaration, metadata fields around the original sealing point, the selected log set, and the final transport summary.

```diff
+ # Fixed in a separately reviewed future batch source, never a CLI bypass.
+ TRANSPORT_MODE = "artifact-only-v1"
+ # Use a new parent/transport schema; do not reinterpret the old policy v1.

  # All existing observer predicates, compiler counts/timeouts and archive
  # byte/mode checks remain unchanged.
+ report["transport_mode"] = TRANSPORT_MODE
+ report["status_scope"] = "original-compiler-checks-and-local-byte-readback"
+ report["remote_artifact_custody_complete"] = False
  receipt_raw = serialized(report)
  save(receipt, receipt_raw)
  save(packet / "report.json", receipt_raw)
  # Existing original_final_baseline and archive(packet, output) unchanged.
  packed, manifest, manifest_raw = archive(packet, output)

- named = [("evidence.tar.gz", packed),
-          ("archive-manifest.json", manifest_raw),
-          ("run/report.json", receipt_raw)]
+ transport = {
+     "schema": "heptakernel.original-compile-artifact-transport.v1",
+     "status": ("ARTIFACT_ONLY_PREPARED" if report["status"] == "PASS"
+                else "COMPILE_FAILED_ARTIFACT_RETAINED"),
+     "transport_mode": TRANSPORT_MODE,
+     "source_commit": report["source_commit"],
+     "compiler_observation_status": report["status"],
+     "archive": identity(packed),
+     "archive_manifest": identity(manifest_raw),
+     "local_observation_receipt": identity(receipt_raw),
+     "observer_receipt": identity(object_raw) if object_raw is not None else None,
+     "full_archive_in_log": False,
+     "full_archive_required_in_artifact": True,
+     "remote_custody_complete": False,
+     "successful_upload_and_external_full_readback_required": True,
+     "original_total_log_base64_cap": MAX_LOG_BASE64_CHARS,
+ }
+ transport_raw = serialized(transport)
+ save(output / "transport.json", transport_raw)
+ named = [("archive-manifest.json", manifest_raw),
+          ("run/report.json", receipt_raw),
+          ("transport.json", transport_raw)]
  # Preserve the existing exact original observer-report append and checks.
  # If compile failed, keep its existing partial/historical handling.
  planned = export_plan(named)
  for name, raw, encoded in planned:
      publish_original_bytes(name, raw, encoded)
  # Preserve every existing final source/raw/packet/archive comparison.
+ need(read(output / "transport.json") == transport_raw,
+      "whole saved transport descriptor finally reread")
+ # Final console summary names the prepared transport state, while keeping
+ # the original compiler verdict separately. No remote-custody PASS here.
  return 0 if report["status"] == "PASS" else 1
```

The final implementation must also use a new failure schema for this new transport contract and preserve the original protected cleanup behavior. Any exception during descriptor save/readback, selected export, final reread or summary output removes an unverified top-level success receipt and preserves the complete available raw child reports and failure evidence. It must not catch a historical f265 overflow and reclassify it as prepared success.

The sketch does not assert an unchanged full function after these edits. The eventual implementation needs an exact reviewed literal delta showing that archive, export, child invocation, original verifier and timeout behavior remain unchanged where claimed.

## Artifact upload and durable recovery

For the smallest code change, the future pinned upload step may initially retain the existing whole output-directory upload with `if: always()`. The complete sealed outer tar is mandatory even though expanded copies are also uploaded. Completeness is judged through that sealed tar, not through the presence of duplicate visible directories.

A later, separately reviewed upload optimization can use a successful bundle containing the existing exact outer gzip, its manifest, the descriptor and the small original receipts. Reusing this sealed archive preserves all logical originals without uploading both expanded trees again. It does not reserialize a report or rebuild a binary. Failure handling must still upload all available raw attempt evidence if sealing did not complete; an absent sealed bundle must never become a successful artifact-only result.

The final transport contract needs the following custody chain:

1. Exact original source/qualification/toolchain identities and the two original compiler invocations.
2. Original raw stdout/stderr, object, receipts, snapshots and modes bound by the same baseline inventories.
3. Exact nested and outer archive bytes with complete member readback.
4. The explicit descriptor and bounded original small log exports.
5. The pinned upload action's observed successful step and official artifact record tied to this source commit/run/job.
6. Full downloaded ZIP size/SHA256 matching the official artifact record, followed by complete sealed archive/member/mode readback.
7. Durable preservation of those original artifact bytes and receipts before relying on them after runner teardown or retention expiry.

No success may depend on an unarchived `RUNNER_TEMP` file or a later regenerated report. Signed transient download URLs are transport details, not durable evidence. Artifact IDs and ZIP digests remain absent until actually observed. The raw JSON and binary originals are preserved as bytes throughout.

## Why compression changes are not the first fix

The original package already uses whole gzip archives, including three nested gzips and retained original log/base64 evidence. The outer artifact is dominated by inherited saved-review/model logs, base64 originals and nested archives, not the12,320-byte new object. Merely reducing FILE/PART chunk size cannot change the combined base64 length. Splitting into more log files also does not reduce that sum.

Additional compression or content deduplication might reduce a particular envelope, but no new compression measurement was made here and no smaller bound is established. External references would require an explicit recovery map proving every original byte and mode can still be recovered from durable, already pinned packets. Omitting source snapshots or original logs without such a contract would lose the original evidence closure.

The proposed artifact-only mode avoids that uncertainty while keeping all originals and the original cap. It changes where the complete package must be recovered, not any compiler test or model result.

## Risks and required later review

Artifact transport relies on the existing authenticated download path and retention window. Loss or failure of that path cannot be masked by a prepared receipt. Recovery must be attempted while the original artifact is available, then preserved durably. The observed policy download proves that this69,277,655-byte artifact was recovered; it does not guarantee a future batch artifact's size or download success.

Nested archive inspection must retain the existing bounds, regular-file/path checks and exact mode/identity comparisons. Direct ZIP metadata may normalize modes or omit expanded hidden paths, which is why the sealed inner manifest is authoritative. No archived code is executed during custody.

Before implementation or activation, root and an independent reviewer should agree on the exact new schema/status names, selected log names, upload coverage and downstream acceptance predicate. Future batch source and actual evidence bindings must remain pending until real receipts exist. This document creates no workflow or active collector and makes no new execution claim.
