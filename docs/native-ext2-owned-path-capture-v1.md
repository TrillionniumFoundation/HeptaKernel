# Owned pathname capture and ordinary ext2 openat composition

The HIA entry `native_ext2_typed_openat_owned_span_v1` captures a caller-owned readable pathname and opens it through the existing parent-aware ext2 provider in one native call. The fresh twelve-object graph has **29 exports, 46 ABI records and 17 rel32 imports**. Its actual local campaign returned **279/279 calls**, including all **231** calls in the previously qualified descriptor lifecycle.

## Interface and execution order

The entry takes three complete roots: an immutable serialized ext2 image, an exclusive **1,340,288-byte** workspace, and an actual readable ordinary source span. The workspace contains the original **1,336,192-byte** filesystem context followed by a separate **4,096-byte** pathname destination. The original context and the captured read view remain disjoint.

The entry performs these operations:

1. Check the exact workspace size before creating sub-borrows.
2. Run the original readonly preparation prefix, including the full-width syscall number, supported flags and FD/OFD allocation admission.
3. Scan the actual source with the complete `native_linux_strnchr_v1` provider, then copy the first NUL-inclusive prefix with the complete `native_linux_stpcpy_v1` provider.
4. Call the complete original `top_prepare_v1` and retain its real full-width plan or refusal.
5. Read the original flags and select the complete original directory or regular-file publication helper using that plan.

All borrowed views end before the next stage obtains its views. The new graph exports four existing helpers through normal HIA declarations and relocations. The original public openat entry and all **53** original function bodies remain byte-identical. The author verifies a complete inverse back to the original source.

The capture succeeds with a non-NUL length from 0 through 4,095. A readable span exhausted before a NUL and before the 4,096-byte limit returns `EFAULT`; reaching the full limit without a NUL returns `ENAMETOOLONG`. Bytes after the first NUL are neither selected as a pathname nor copied. The destination suffix retains its previous bytes.

Preflight and capture admission refusals preserve the complete workspace. After successful capture, an ordinary filesystem refusal retains the captured prefix and follows the original provider's context behavior. An inconsistent copy-provider return produces `EIO` before publication and does not promise rollback of the already copied private prefix.

## Complete native matrix

| Actual entry | Returned calls |
|---|---:|
| Standalone owned pathname capture | 48 |
| Combined capture and parent-aware openat | 69 |
| Original descriptor initialization | 3 |
| Original descriptor dispatch | 159 |
| **Total** | **279** |

The standalone cases cover empty and short readable spans, NUL at length 4,095, missing NUL at and beyond the limit, malformed destination sizes, non-UTF8 names, cross-page spans and bytes after the first NUL.

The remaining 231 calls retain the original three 77-step flows for 1,024-, 2,048- and 4,096-byte ext2 blocks. Every original result, request patch, complete image/context/output state, and FD/OFD row is compared. Actual image, workspace and output allocations persist throughout each flow. Each open receives a distinct readonly source mapping; the caller never prepopulates the private capture destination.

All 117 source roots are completely readable and backed by actual readonly data pages. Inaccessible guard pages lie outside each declared readable root. End cases place the NUL in the final readable byte and verify that capture does not cross the root boundary. Complete readable bytes, mapping permissions and lifetime through return are recorded and checked. The memory helper opens only the already mapped libc with `RTLD_NOLOAD` and binds `mprotect`; its requests and all protection changes are separate from subject-library loading.

## Compilation, stack and replay

Each complete object is compiled twice with an empty PATH. Together with the unchanged ordinary admission gate compiler, the fresh build records **25 HIA compiler processes and one native gate call**. The gate admits the same sealed object bytes that are linked and later loaded.

All 29 exports pass the unchanged **65,536-byte** stack policy, including its **three-times complete call bound plus 4,096-byte reserve**. The maximum required stack is **65,104 bytes**. The new helper route removes the redundant nesting of the original public prologue while retaining every original helper and public function.

Independent saved verification replays all **279** complete observations, preserving the original continuous state, source mappings, guarded allocations, full-width returns, loaded text and complete stack analysis. All **20** semantic corruption controls are rejected after rebinding the mutated artifact identities. Saved verification and these controls perform no new HIA compilation, admission-gate invocation, subject call or memory-protection operation. The complete **404-file** source union is unchanged before and after the actual campaign.

The preserved development failures include the unreachable prefix block, duplicated function-local SSA names and the complete old nested-call stack bound. They remain separate from the successful R4 execution.

## Integration boundary

This qualification covers stable, caller-owned ordinary buffers. The new workspace needs **328 whole pages**, which exceeds the previous 327-page capacity by 896 bytes. Integration must establish that larger live lease, a real address-space pathname acquisition path, and the corresponding production caller lifetime.

This campaign performs no guest or physical-page operations. Default runtime adoption and full Linux acceptance remain pending. The complete syscall and source-family obligations in the repository ledger retain their existing status.

## Evidence

The [R4 execution record and source manifest](../validation/native-ext2-owned-path-capture-r4-20270102/README.md) contain the exact successful driver, all 20 semantic-control results, the ten added source identities and the immutable identities of the complete build/native/saved originals retained on ROG. The original durable job completed with exit code zero and empty stderr. The complete local archive and independent member readback are linked from that record. The independent hosted execution is recorded below.

## Independent hosted workflow

The workflow `.github/workflows/native-ext2-owned-path-capture-v1.yml` runs the same complete ordinary-buffer graph on an Ubuntu 24.04 runner with Python 3.12. Before execution it freezes all **411** execution and restoration inputs, including their complete bytes, modes, immutable copies and interpreter identity. Its **412** watch paths additionally include this component document. Before-and-after checks cover the entire **404-file** native/saved execution union and the remaining validation and restoration dependencies.

The workflow runs the 29 pure contract tests, 13 original Core restoration controls, exact Core/profile restoration, 25 HIA compiler processes, one native admission gate, all 279 native calls, saved replay of all 279 observations, and the 20 semantic corruption controls. It retains the complete already mapped libc image used for memory protection. The workflow archives complete originals with an indexed file-by-file verification; if archive creation fails, the raw evidence tree and any partial archive/index are uploaded separately.

The R3 workflow static check passed all **8** Bash blocks, **4** Python blocks and YAML parsing with the frozen source set unchanged. This static check performs no HIA compilation, native subject execution or guest execution. The [original static result](../validation/native-ext2-owned-path-capture-r4-20270102/hosted-workflow-static-r3.json) is preserved alongside the local R4 campaign. Independent hosted run [53333259429](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53333259429) at commit `3072642816364ba82ae5fbe30e6906baf5cb1d04` now passes every execution and verification step. Its final source-pinned checks confirm all 25 HIA compiler processes, one gate, 279 native calls, all 279 saved observations, 20 semantic refusals and complete source preservation. The runner also verifies every member of its **2,318-member**, **9,915,072-byte** raw archive before upload. The uploaded ZIP is **10,117,916 bytes**, with SHA-256 `977f04eed3f1a1f59a49ead8728165c3111275f14c667ad7260650a69c313aa8`. The [hosted receipt and complete decoded job log](../validation/native-ext2-owned-path-hosted-20270102/README.md) preserve the API, log and immutable workflow evidence; the uploaded archive binary was not downloaded during this review.
