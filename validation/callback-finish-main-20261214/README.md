# Main callback completion: independently observed standalone PASS

This directory retains the actual main-branch callback completion result at source `84d9f2833b1a9f72898c668914f0ad47a4a13c52`. [Run 49293925220](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49293925220) and [job 151668211747](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49293925220/job/151668211747) completed successfully on 2026-12-14, from **13:22:17 to 13:24:11 UTC**. The final CI receipt was printed at **13:24:02.1162284 UTC**.

This is a fresh execution after promotion of the standalone component to main. It does not reuse the earlier source-`6e5de547` run as main execution evidence. Its inventory below contains only this job's calls.

## Actual measured result

The original coordinator returned normally **1,216 times**: **1,199 admitted-shape calls and 17 shape refusals**. This is also 1,184 original campaign calls plus 32 original control witnesses. The campaign categories are 896 boundary, 3 pattern, 64 random, 16 same-allocation repeat, 13 shape, and 192 single-bit cases. The category count of 13 belongs to the main campaign; the total of 17 original shape refusals includes the original control witnesses.

The 32 separately compiled source variants also returned normally. There were therefore **1,248 total native coordinator calls**, comprising 1,216 original calls and 32 control calls. Same-allocation repeat calls are already included in these totals.

The independent saved trace replay checked **838,684 owned payload bytes and 319,488 guard bytes**. It replayed the full attempt/return journal, the seeded inventory, all 32 original control witnesses and all 32 compiled control calls. Replay added **zero native calls**; replay records are not additional executions.

For an admitted shape, the logical roots contain 672 bytes. The complete 160-byte frame and 480 runtime bytes outside the specified writes were preserved. Each call also carried 256 guard bytes. Source, tools, original objects, loaded text and saved roots were reread by the completed host campaign, as recorded in the exact CI receipt.

## Original graph and measured standalone stack

The ordinary graph retained **one object, one ABI record and zero relocations**, within the unchanged capacity of 24 objects. The original source, ABI, native report and host report identities are retained in `ci-receipt.json` and `result.json`.

The linked original library is 13,552 bytes with SHA-256:

`adb9c3f269507acfac38b9ced6251b74a440e9e5ac245486ab278a83a44b4fa9`.

The checker traversed five reachable functions and measured 2,232 bytes at the exported entry. Including one call-return word gives 2,240 bytes. The unchanged standalone rule gives:

`3 × 2,240 + 4,096 = 10,816 <= 65,536 bytes`.

This is the ordinary component's standalone bound. It does not prove the syscall callback stack or the default runtime's complete call graph.

## Evidence identity

The entire decoded job log, including its leading UTF-8 BOM, is retained as `job-151668211747.log`:

- UTF-8 length: **163,325 bytes**.
- SHA-256: `181fb23109d53e168e625472803e1311ab756197bc2c8b35ee1cd313df6a3cad`.
- Complete JSON records: **48**, each indexed by its log line and timestamp in `json-observations.json`.
- The exact final receipt JSON text is preserved separately as `ci-receipt.json`. The observation index stores each record's original JSON text, preserving full-width integer literals.

The artifact API and the completed upload log both identify:

| Field | Observed value |
| --- | --- |
| Artifact ID | `16754159804` |
| Name | `native-callback-finish-84d9f2833b1a9f72898c668914f0ad47a4a13c52` |
| Compressed bytes | `16926395` |
| SHA-256 | `8817272679a0302ac741601e4d47c9785a03b4a1e96939b63ee0b98566cbc9a8` |
| Created | `2026-12-14T13:24:07Z` |
| API expiration at observation | `2026-12-21T13:24:03Z` |

[Artifact API identity](https://api.github.com/repos/TrillionniumFoundation/HeptaKernel/actions/artifacts/16754159804) and the full API snapshot are retained. **This new ZIP was not downloaded for this evidence commit.** The compressed byte count and digest above are the mutually matching GitHub artifact API and uploader observations, not a claimed independent archive-byte hash. No archive member was executed. The earlier source-`6e5de547` archive readback remains a separate historical audit.

The host report printed by this job is 746,005 bytes, SHA-256 `1d2ecc0ae0f004cd0d52dc49097f0425c558b82fa5e9f9d05883e66f3f5ede70`. The native report is 53,321 bytes, SHA-256 `59c3fc18f0f02938a5dbd133d2a18684a70a4010fe88ddef2beae20336efcdf2`. These are report identities observed in the CI receipt; their archive contents were not reread here.

## Qualification boundary

This result qualifies the ordinary host component at the exact source commit. The host observes terminal state only. It does not observe intermediate publication order or prove that the scalar frame address equals the owned frame's address.

The receipt retains all of the following:

- `architectural_return_qualified=false`.
- `syscall_stack_qualified=false`.
- `runtime_qualified=false`.
- Actual syscall returns, privileged host executions and guest executions are all **zero**.
- `full_linux_acceptance="HOLD"`.

Main's qualified default runtime remains the separately established 87-object runtime. The 96, 97 and 98 candidates have their own runtime evidence requirements. This standalone PASS neither supplies those results nor establishes Linux-wide acceptance.

The evidence collector made only read-only API and log observations and created this JSON/Markdown/log commit. It did not alter source, tests, workflows, refs or permissions, and did not run native code, local ELF files or additional probes. The component documentation is unchanged so that retaining this evidence does not change a host source-input document again.

## Files

`run.json`, `jobs.json` and `source-commit.json` preserve GitHub identity and completion metadata. `artifacts.json` preserves the artifact metadata snapshot. `result.json` states the evidence interpretation and its limitations. `manifest.json` binds every other file in this directory by UTF-8 byte length and SHA-256 and explicitly excludes itself from the file inventory.
