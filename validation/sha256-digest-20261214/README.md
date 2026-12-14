# Full native SHA-256 digest: observed host qualification

The existing isolated workflow passed at source commit `352df88559d0770b0de112276ca815c4ab6c51a0` on 2026-12-14 UTC. This evidence-only commit records that completed run and does not introduce or execute any new native tests.

- [Run 49218565978](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49218565978)
- [Job 151414635126](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49218565978/job/151414635126)
- [Complete artifact 16721349750](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49218565978/artifacts/16721349750)

The job ran from `2026-12-14T05:59:56Z` to `2026-12-14T06:02:06Z`. The host PASS was printed at `2026-12-14T06:01:55.9005338Z`, followed by the complete CI receipt at `2026-12-14T06:01:57.6098202Z`. GitHub reports completed/success.

## Observed inventory

| Observation | Count |
| --- | ---: |
| Original caller, original compression-provider graph | 206 |
| Original caller, controlled C-provider graph | 422 |
| All original digest caller invocations | 628 |
| Guarded original invocations | 602 |
| Guarded shape refusals | 26 |
| Protected shape refusals | 26 |
| Complete original-graph digests compared with hashlib | 180 |
| Controlled successful calls | 24 |
| Controlled refused calls | 372 |
| Actual returned-root replays | 12 |
| Directly observed C imports from the original caller | 919 |
| Separately compiled normal-return controls | 36 |
| Total native caller invocations | 664 |
| Additional C imports observed from compiled controls | 59 |

The original caller and all 36 compiled controls returned normally in this recorded host campaign. Compiled controls do not increase the 628 original-caller count. The ordinary original-provider graph and separate C observer graph retain distinct acceptance scopes; the latter is not ordinary-gate-qualified.

The actual HIA caller performs IV initialization, full-message block staging, one- or two-block padding, big-endian length encoding and final digest publication. The host compares complete results with its independent prime-derived scalar oracle and `hashlib.sha256`; the 180 real digests therefore qualify the recorded native one-shot caller, rather than host padding around a bare compressor. No streaming API qualification is inferred.

The independent saved-trace readback reported PASS for exact seeded inventory, complete guarded roots, all call-time C observations, twelve actual returned-root replays and all 180 message digests. It compared **317,879 root bytes** and **115,584 guard bytes** across guarded original calls. Replay itself added zero native calls. Direct provider-import counts apply to the controlled C graph; the unchanged real compression body is not instrumented.

## Original graph and compiler custody

| Build measurement | Observed value |
| --- | ---: |
| Original objects | 2 |
| ABI records | 3 |
| External rel32 relocations | 1 |
| Ordinary native-gate capacity | 24 |
| Caller text | 10,081 bytes |
| Unchanged compression-provider text | 20,942 bytes |
| Measured export stack | 11,032 bytes |
| Export plus one outer call return | 11,040 bytes |
| Required stack under the original policy | 37,216 bytes |
| Fixed stack capacity | 65,536 bytes |

The required stack equals `3 * 11040 + 4096`; the policy and capacity were not relaxed. The measurement covers the standalone complete caller/provider graph, not a kernel call site. The run reproduced the original five compiler stages, retained two identical empty-PATH compilations for each original object, passed native admission and bound complete original and linked text.

| Original artifact | SHA-256 |
| --- | --- |
| HIA digest source | `cca84464f68418ee2bb3787773f20c691a05beb16e6e9190273659a85ced9960` |
| Unchanged compression source | `8a66298c99a8e9293c98e15997b8776af773a26dc7b2ffa4edb9794bc02fc929` |
| Caller object | `47c94033e9e0c55ae3acaabd540243f35f19b27c1df3bbd009d41cfa507d627f` |
| Compression-provider object | `4d53957a5fed10fc9c02439dddca676d8e5b84e4e9b8104b9ff212ffa28b9a7e` |
| Native report | `f2103effa9d78562275117ccd87cd1317c60df319d5c9169cb57bf5ac8ba4cee` |
| Host report | `5f925357faaf32a411a6fdddd91bd57d2d71da342c0fea1b65804a491fe09224` |
| Complete saved call trace | `d8463ead402cd2539dd7dad93e17d4beab0a2ce8cc32ab1fa6525be1ef09fba3` |

## Exact retained evidence

The unedited `job-151414635126.log` contains **181165 UTF-8 bytes**, SHA-256 **d751efb6d019cf9a50314abed111a9647c0156ad19ff3f9401448fddc5d69044**. The full reconstructed `ci-receipt.json` is **15,888 bytes** with SHA-256 **f83b3395dc4f1c50962d35268557dd1a2b7d05ecad00147afebd6e589b949884**. Both length and digest exactly match the CI step's separately printed identity of its actual `report.json`; `ci-receipt-identity.json` preserves that identity.

`build-observation.json` and `host-observation.json` preserve the emitted summaries. `printed-json-observations.json` preserves all complete JSON output lines with timestamps. `run.json`, `jobs.json` and `artifacts.json` preserve API metadata. `manifest.json` binds every other retained evidence file in this directory.

The complete uploaded ZIP has artifact ID **16721349750**, **16,886,357 bytes**, SHA-256 **da51a1ccfcfd306c65e966d9be7d0ac055195eca26e2496d311921a86f20ce7a**, and GitHub-reported expiration **2026-12-21T06:01:58Z**. It retains the five compiler directories, both original objects, original gate/link/text evidence, C observer source and objects, changed control sources and compiler outputs, complete roots, seed, inventory, journals, trace/replay files and protected-child results. This commit retains the raw log and exact receipt/ZIP identity; it does not claim to contain an extracted or reuploaded copy of the complete ZIP.

## Acceptance boundary

The observed result is **native one-shot SHA-256 host component PASS**. `runtime_qualified=false`, `kernel_integration_qualified=false`, `guest_executions=0`, `full_linux_acceptance=HOLD`, `security_certification_claimed=false` and `constant_time_verified=false` remain explicit. No kernel Crypto API integration, guest operation, FIPS certification, constant-time qualification, streaming lifecycle qualification or complete Linux acceptance is established by this run.

See [the component documentation](../../docs/native-sha256-digest.md) for the original contract and campaign rationale. The unrelated 87-object runtime's earlier timeout is separately recorded as [partial, incomplete evidence](../native-ext2-87-timeout-20261214/README.md), not a runtime PASS.
