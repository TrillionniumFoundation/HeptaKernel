# Observed standalone executable image plan CI

**PASS on source `1180d2538e5c0d992ab38027c7f4335956a01803`**: [run 49326517248](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49326517248), [job 151783740362](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49326517248/job/151783740362), attempt 1, **2026-12-14T15:57:17Z–2026-12-14T16:01:03Z**. This is an ordinary component qualification using legally allocated owned buffers. Default `execve(59)`, live image publication, hardware transitions and whole Linux acceptance remain unqualified.

The complete original job log is retained as `job-151783740362.log`: **191030 bytes**, SHA-256 **`825157602092a177bcca51cb0244b8e4b34f7fa522619d25aa3b1890c80f673e`**. The exact final JSON receipt was printed at log line 1830, 2026-12-14T16:00:40.5368496Z, under schema `heptakernel.disk-init-exec-image-plan-ci.v1`. It is retained without rewriting its original JSON text. The other 80 single-line JSON observations include compiler/progress output; their number is not an execution count.

## Actual admitted execution inventory

| Category | Observed entries |
| --- | ---: |
| Original campaign | 3253 |
| Original graph witnesses for caller controls | 32 |
| Compiled caller controls | 32 |
| Ordinary controlled provider fixtures | 19 |
| **Total component entries** | **3336** |
| Prepare entry | 847 |
| Validate entry | 2489 |

The original graph accounts for **3285** entries. The **51** compiled source variants comprise 32 caller controls and 19 provider fixtures. All use normally returning source and legal declared buffer extents; there are **0** deliberate memory faults, inaccessible-memory probes, protected-memory probes or machine-code mutations. The 34 original shape refusals and 1080 actual prepared-root reuse entries are subcounts of the 3336 total, not additional calls.

The report lists FD-plan / metadata / layout / page admitted paths as **2101 / 2042 / 1908 / 1891**. These are classifications from the original caller and model, **not independently instrumented provider calls**, and receive no extra native credit.

The replay reports **3336** complete attempt-and-return records, **285119812** owned payload bytes, **570239624** before-and-after payload bytes and **1172608** guard bytes. It checks the exact seeded inventory, read-only inputs, complete private plans, complete recomputation workspaces and actual prepared roots reused without host reset. Replay adds zero native calls.

## Exact graph and fixed stack policy

The unchanged ordinary admission gate reported **7 objects / 16 ABI records / 10 relocations / capacity 24 / code 0**. Both caller exports bind to the same complete caller object. All six original provider objects, all ten native import relocations, complete loaded text intervals and the 5344-byte concatenated metadata section were checked by the CI builder/host workflow.

The complete transitive ordinary stack requirements are **45760 bytes for prepare** and **49648 bytes for validate**, inside the unchanged **65536-byte** standalone reservation with **3× plus 4096** policy. These are component bounds. The actual integrated syscall callback stack still requires a separate proof.

| Original provider | Source SHA-256 | Object SHA-256 |
| --- | --- | --- |
| fd_close | `7789f716b5e3292d775e355185546a358c98274d3f5fc69d91ed9bc7fde9ba8b` | `2d00884ac4fb2527592400ba294e13db7a6a2f89486310a5a8bffef3353eb8d4` |
| fd_plan | `8469921b5baddbdc105a92c79531c1a93c67472355e9f00b78cc1461181e4134` | `d71157e5b693dc0dbab938519998ba0adf4b24c1b512f123ca73b8cf38035c59` |
| fill | `97499a1f3e5797552f4c839bc134e2131d41c6b58fd25367f2a7a7c76b939eb0` | `e16743d1bd567efc069b530e07fbb07899afc49db1628ecd88907de606388a7a` |
| layout | `8b666a7ac0ae2d0421f2fd175fa4dfd5053a40b8b4145c3adc923ee65d5794a6` | `029b291ed2df971abb56e1e045a98201b01c43902851008c21b29fccdfe843ee` |
| metadata | `2b17b72c120241525610c8101df5f3323cf96f2b2381d0cd9f3419a3286d3109` | `f60b9da5ce77ed2ab1ad5166ac6bc28f60fe7e77b7653006ed90becf82424113` |
| pages | `1dedd05b6d9c6d1cf7521f8f307ff9453361073baad97902c7dcbae1eeec6ea0` | `9938dde4987757951bcce5707d6337a0c7ea07183e3611d3e6ef8910f8eb347d` |

The host report is **2033484 bytes**, SHA-256 `a20db84f63d933e36aeaba224b0635684f8fd45c69591de78025ce44b5a97ee6`; the native report is **126988 bytes**, SHA-256 `e456aa0b5ece96d7f7723a2c1a477d3e10303953b7a8adeecc849abad54a36c2`. Their identities come from the strict final CI receipt. The workflow rechecked the original and controlled graphs, exact inventories, source/tool/object/loaded-text custody and unchanged tracked/untracked repository state before printing PASS.

## Artifact identity and collector scope

GitHub Actions uploaded [artifact 16775717380](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49326517248/artifacts/16775717380), named `native-exec-image-plan-1180d2538e5c0d992ab38027c7f4335956a01803`, **335023647 bytes**, SHA-256 `07611db18614cc4c2e512a747855d7f94dd58adf5e58dd8e90022d9bd5bc4ef8`, expiring **2026-12-21T16:00:41Z**. The artifact API and the uploader's original log agree on ID, source run, size and digest.

The collector read the entire job log, all run/job/API metadata, the original final receipt and the following seven complete repository files. The full artifact ZIP and its native/host reports were **not downloaded or independently replayed by this collector**. Full artifact reread/replay assertions above are attributed to the successful recorded CI; they are not a second execution or an independent archive-member audit.

| Exact source file | Git blob | UTF-8 bytes |
| --- | --- | ---: |
| `src/disk_init_exec_image_plan.hepta` | `d9e3b02c3c454126c89f9ca4e2347d602cefe6d7` | 17261 |
| `compatibility/disk-init-exec-image-plan-abi.json` | `b4ef0fd451b7a18461534a22bb5c671f0923130a` | 9686 |
| `tests/disk_init_exec_image_plan_build_support.py` | `be79e7db293b70d30c6ba305c2aa7b57b929fa0f` | 25225 |
| `tests/test_disk_init_exec_image_plan.py` | `925f4ae914db3f2b1f09d5b106b617597652745e` | 48777 |
| `docs/native-disk-init-exec-image-plan.md` | `f2f9abb2454009489f27bf14ba9d453bd7b7fa41` | 9389 |
| `docs/native-disk-init-exec-image-plan-host.md` | `8011634bb476ad384fb1a62fd5ba1d7f651519ef` | 9249 |
| `.github/workflows/native-hia-exec-image-plan.yml` | `01cd9693165fd5053ada0e4c3dfd61a7c4840f4e` | 19666 |

The fixed host includes the explicit nonzero last candidate-file byte used by the 4095-byte-copy witness. This preserves the full legal 4096-byte allocation and makes that normal-return control deterministic. The production HIA source and six provider objects remain the exact recorded versions.

## Remaining functional boundary

The public component receives a 9072-byte read-only input snapshot and private 43752-byte plan/work regions. It materializes the bounded candidate privately and validates by complete input freshness plus complete recomputation. It does not mutate live roots. Early validation refusal preserves workspace; late mismatch may leave a complete private READY workspace while returning refusal. These are terminal-byte observations, not observations of intermediate READY writes or an atomic commit.

Actual image replacements, hardware/privileged host executions and guest executions are all **0**. The NONBLOCK sidecar freshness envelope, pathname/argv/envp capture, user stack construction, live mapping and FD commit, real callback stack, architectural return and default syscall 59 route remain pending. `runtime_qualified=false`, `default_execve_supported=false`, and `full_linux_acceptance=HOLD` remain unchanged.

No existing production source, test, workflow, native object or reference is modified by this evidence commit. A local earlier result and any future main revalidation have separate source/run identities and must not be merged into this count.
