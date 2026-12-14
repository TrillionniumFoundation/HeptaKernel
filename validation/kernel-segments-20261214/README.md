# Native HIA visible selector reads — observed CI PASS

Exact source **`255acdad0c90665aed593d09d1b59eef508be33a`** completed [run 49317393692](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49317393692), [job 151751052505](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49317393692/job/151751052505), successfully from **15:22:52 to 15:24:26 UTC on 2026-12-14**. This directory retains the original complete log and both the native qualifier summary and final source-bound CI receipt.

## Observed results

| Check | Observed result |
| --- | --- |
| HIA FS/GS selector subject calls | **128**, 64 per selector |
| Independent assembly-oracle calls | **256**, before and after each HIA read |
| Original kernel objects preserved byte for byte | **35** |
| Malformed-source compiler refusals | **20**, rejected output never executed |
| Deterministic native compiler generations | **4**, byte-identical under the successful workflow assertion |
| Source inputs re-read by CI | **52** = 9 project + 43 fixed upstream files |
| Complete artifact files re-read by CI | **359** |
| Root Git status / final upstream pin | Strict clean / exact pin |
| Selector writes / MSR accesses / privileged subjects / guests | **0 / 0 / 0 / 0** |

The native compiler is **873,532 bytes**, SHA-256 `2242fb0e1335f2d70df3f5a69c09a2f6aa4ecf811f87da80308e0dfeef0c87c2`. Its committed complete HIA producer source is **597,526 bytes**, SHA-256 `f390f38b5f07f59280e378b9e03b9bd68fb597482c5ad589027108c078a08f5d`. Both identities independently match the experiment manifest and successful receipt. The candidate reports 137 functions, 1,911 blocks and 10,033 operations.

This isolated `kernel-seg.v1` profile uses instruction capacity 11,000; workspace 2 MiB, function capacity 192, block capacity 2,048, relocation capacity 16,000 and source/output limit 1 MiB remain explicit. The preceding original kernel and capture producer bootstraps both emitted PASS receipts. Their exact locked hashes and original receipts are retained; no production compiler lock was changed.

## Scope and limits

The new operations read the **visible FS or GS selector** into a zero-extended u64. Their emitted XOR/MOV sequence clobbers arithmetic flags. The profile conservatively requires the privilege effect, while the measured selector instructions themselves run as ordinary host code. No old privileged object is called by the selector-preservation campaign.

This does not read FS/GS bases, clear or load a selector, modify an MSR, establish a safe SWAPGS transition, capture authoritative complete TLS state, commit TLS state, or qualify a real default arch_prctl syscall. No particular nonzero-selector coverage is inferred from the count-only log. The full report and raw read traces remain in the artifact, which this collector did not download.

The manifest explicitly retains `experimental_profile=true`. **TLS hardware snapshot/commit, runtime qualification and full Linux acceptance remain false/HOLD.** The earlier local qualification is separate and is not added to these CI counts.

The old source `3f654b62f878aff82aed160ee8c8de17d1d4fc44` failed [run 49315655962](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49315655962) before any new selector subject call because a required producer-directory argument was omitted. That failure remains preserved independently. The successful source includes the argument fix and strengthened complete manifest/upstream-pin readback.

## Source and evidence custody

Ten complete source files were fetched and hashed independently: the nine project qualification inputs plus the existing capture producer CLI dependency. All 43 upstream files are fixed to `565ee9bb13c06e6aaf748611747617379b76c4c2` by the successful workflow; this collector does not claim to have independently re-downloaded that complete upstream set in this collection.

A separate read-only overlay audit is pinned to main `cc58073ab279f8ad483cfa2938867a76d5f2f04d`: exactly seven component paths are new, and nine existing producer/lock/overlay dependencies were fetched at both revisions and are byte-identical. The two branches share parent `a7a470af4007ecf709f85167857cf2971d213338`; the main commit's complete 45-path change list intersects none of the seven new paths. No default runtime, architecture source or existing production lock is required in the component overlay. This audit does not reattribute the candidate run to a future main commit.

The complete decoded log is **125,997 bytes**, SHA-256 `f11918b461d4a502b5e036c0679a9c3d98cdc9796f0ee32a3e8d1915f5fef511`. The CI-bound qualification report is **26,628 bytes**, SHA-256 `ccfd67d130ae7a8cb00cb8625b4dd5386c678f08ae841b2d1f59d9b1323ac142`; its full contents are not copied into this directory.

Artifact [16774590208](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49317393692/artifacts/16774590208) is **14,805,450 bytes**, SHA-256 `473efb06de16866b1a9de3c2803cdf18a3df5233583c716635ac226e211ff2ee`, expiring **2026-12-21T15:24:18Z**. API and upload-log identity agree. Its ZIP was not downloaded or executed by this collector.

`manifest.json` binds every other retained file. No source, test, workflow, existing lock or ref was changed by this evidence-only commit; the collector ran no repository program.
