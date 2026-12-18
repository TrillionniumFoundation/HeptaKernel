# Canonical interpreter recovery and current-source brk/Linux checkpoint

## Completed brk/Linux comparison

The new Linux Make campaign used the brk component built at exact Git source `5acb631c31252efc6cc7bcb46b34be48a49f307e` and the separately bound Linux Make entry from `aacaf602b5a9ac723d84607e34bed2ec2b667286`. It did not relabel that composition as a full checkout of this later evidence commit.

Job `1a287135f71-774e-40ae` completed with exit 0, complete durable output and confirmed terminal publication. Its actual result is `CURRENT_GIT_BRK_LINUX_MAKE_AND_SAVED_READBACK_PASS`: two host processes made 47 target brk calls; four pinned Linux boots made 94 target calls and recorded eight real SIGSEGV observations. Four existing HIA guest traces were fully reverified. No new HIA guest or native build was executed by this comparison. Fresh and saved Make targets both returned 0. All 3,054 materialized source files and 117 pinned tools stayed unchanged.

The full campaign report is 712,895 bytes, SHA256 `9aaae2decbd4fbd55b6b02162ba46a3940454e507736d42b2b99295f7b475460`. Complete artifact preservation is a separate in-progress task; this summary does not replace the original bytes. The comparison keeps its existing scope: only address bases are normalized, full observed memory is compared, and identical resource-exhaustion thresholds are not claimed.

The complete Make77 HIA/native/host/CI archive is included under `../brk-current-git-make77-evidence-20261217/`. It preserves 1,749 files (71,871,843 original bytes) and 104 directories. All originals were hashed before and after, and every archive member was independently reopened and compared to the original. The 3,423,717-byte archive is Git blob `fde89287aad36cc9f09bd9192cb6537f78c37a9e`.

## Actual interpreter mismatch and correction

The first NONBLOCK106 history job `1a28707b7fd-774e-403c` failed in both ordinary and DUPFD paths at the unchanged assertion comparing complete saved and fresh closure-worker argv. The original build and independent verifier used literal `/usr/bin/python3.12`; the attempted histories used literal `/usr/bin/python3`. Both paths resolved to the same binary, but the argument vectors differed. The full stderr and original summary are retained. The dependent pinned history was blocked and no successful history report was produced.

The first matrix job `1a286fe3835-774e-3ffd` had entered the cache prerequisite and a second runtime revision appeared. After the history failure identified the interpreter mismatch, this owned matrix was cancelled to preserve the original successful runtime and avoid continuing a batch whose final immutable-runtime check could not accept a replacement revision. Its authoritative terminal is cancelled, exit -15, with complete durable output. It is not a passed or timed-out matrix. The separate original105 GitHub CI was not cancelled.

The successor drivers retain the original closure argv assertion. They derive the exact invocation from the successful original build summary, require the independent verifier and both saved closure workers to use it, and bind the actual executable's full byte identity. The matrix retains the original workflow variables and separately records the actual PYTHON adjustment. All target names and their order remain unchanged. The seven-field `execution_python_binding` records this adjustment for strict downstream collection.

The successor uses a fresh physical `matrix-build82` directory at the same original logical build path. Four existing fixed Linux reference directories are mounted read-only. The original successful native106 report, image and sources are reused without modification.

Preparation82 retained a genuine failure in an additional source-identity check: a worker-program digest was mistaken for the digest of the entire closure module. Preflight83 checked that complete module against the bound frozen source manifest and retained its exact argv assertion. It actually returned `BOUND_INTERPRETER_AND_FROZEN_INPUTS_READY`, exit 0, stderr 0. All 3,037 source files, 117 tool files, original runtime files and revision list stayed unchanged. Both drivers produced the same binding from real original reports. Neither preparation executed native builds, HIA guests, Linux workloads, the matrix or histories. Both failed and successful preparation records remain intact.

## Actual successors at publication

- Matrix82: job `1a2871b23a1-774e-4101`, request `748691010472773627155d5acacd79080f93fb80`, driver `fe4a5515d3d3c69fcbc3d46e3fd9529aec1b9c7e`; launch confirmed.
- History82: job `1a2871c1916-774e-410e`, request `7f169acb3dd7ef4aee95f5008eefa00f1e54aeaf`, driver `f22618997f03c0324a698f2aaba49bfda219f867`; authoritative state running on exact-key reconciliation. The first MCP call timed out. Reconciliation returned reused=true and retried_launch=false, with no second workload launched.
- Complete collector: gated on both successful successor summaries and its updated interpreter-bound preparation. No successful matrix, history or full-runtime qualification is claimed at this checkpoint.

## Preserved launch uncertainty

The earlier Linux80 request `1a2870b5b21-774e-4065` had an unknown launch outcome. Exact-key reconciliation did not replay it. The official retire-unobserved API confirmed a fence against future execution of that original launch identity. Historical execution and business effects remain UNKNOWN; historical non-execution or reversal is not claimed. Linux81 used a distinct directory and key after the confirmed fence. Original requests, timeouts, reconciliations and fence receipts are retained.

Default syscall-12 and whole-runtime integration remain incomplete. Full Linux acceptance remains HOLD.
