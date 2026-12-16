# Shared-VM component CI observations

These files preserve three completed CI jobs at their exact source commits. The complete job logs, source workflows, final receipt lines, run/job metadata and artifact metadata were read back through the GitHub connector. All steps succeeded; each receipt identifies a clean source tree and matches the source workflow hash. Artifact ZIPs were not downloaded or independently replayed by this readback. This evidence commit adds zero native calls.

| Component | Qualified source | Observed result | Scope |
| --- | --- | --- | --- |
| Shared usercopy planner v2 | `60b8cf0888e3f459d957e04a8e1c22c3346ed5da` | 1,569 original ordinary calls and normal returns: 1,306 success, 204 integrity refusals, 25 address refusals, 34 shape/request refusals | Ordinary read-buffer planning and complete recorded-root replay; no physical backend, user-byte copy or actual heap PT0 observation |
| Inactive heap publisher | `9691f7d34285c7c64708f77f416c1c56aa4d3a78` | One original native object, 65,269 text bytes; standalone policy requirement 42,016 / 65,536 bytes | Compile, exact linked-text binding and static standalone-stack analysis; zero subject entries |
| Inactive shared usercopy transfer | `dbcb7ba5161b04defd9cc67cfa997d037a040456` | One original native object, 33,575 text bytes; standalone policy requirement 37,504 / 65,536 bytes | Compile, exact linked-text binding and static standalone-stack analysis; zero subject entries |

The planner CI recorder reread 2,853 bound files (44,180,749 bytes), including complete saved input/output roots, raw pre-call and post-call guards, and recorded allocated/payload spans. Its campaign compared 103,196,355 root bytes. It did not reload the native library or dereference historical numeric process addresses. The old underlying provider invocation count was not instrumented separately.

The publisher and transfer jobs recompile their HIA sources using the unchanged pinned kernel producer. Their standalone stack measurements do not establish the complete syscall or VM-coordinator stack. Their physical consumers remain inactive. No predecessor runtime qualification is transferred to either replacement object.

This commit also completes the transfer author's explicit input inventory by adding the original `src/disk_init_usercopy_plan.hepta` dependency read by `predecessor.compose()`. The compile builder already listed that source. Regenerating the source and ABI preserved all 46,736 HIA source bytes and SHA-256 `77e6828a99ef052b560fe746ed076ad2bc283ac4235e53e7172a0a7ff9432aad`; the author and generated ABI changed. The original transfer job above qualifies its recorded source commit only. A fresh job is required for this updated metadata tree.

`full_hia_rewrite_complete=false`; `full_linux_acceptance=HOLD`. Shared coordinator transactions, actual syscall 12 integration, composed runtime stack, real physical publication and transfer, and complete runtime qualification remain separate obligations.

## Complete transfer inventory follow-up

The exact source tree `8be1c5a2596eb02c3776af09280aa6266a9c6c20` now has a successful fresh transfer compilation receipt in [shared-transfer-complete-inventory](shared-transfer-complete-inventory/independent-readback.json). The intervening tree stopped at its old fixed ABI hash before compilation; the builder now binds the regenerated ABI and rereads all eight author inputs. Both the HIA source and the 33,575-byte original native object match the prior successful transfer job. Its standalone requirement remains 37,504 / 65,536 bytes, with zero subject calls. Runtime and physical-transfer qualification remain open.

The shared VM coordinator source checks are recorded separately in `shared-vm-source-structure.json` and `shared-vm-independent-source-review.json`. They are pure source checks. The delivered coordinator builder and workflow compile and inspect objects only; they do not deliver or execute a new transaction-call campaign. Whole-runtime stack and native transaction qualification remain open.
