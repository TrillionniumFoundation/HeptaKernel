# Bounded wait4 no-child host source plan

This package freezes a new standalone host validator for the conditional wait4 no-child bridge candidate. It contains source and requests, with **zero candidate execution by the author**. ROOT owns repository publication and the single new workflow activation. The default kernel bridge is unchanged.

## Frozen inputs and interface

The final runner is [validate_hia_wait4_nochild_once.py](../../../tools/validate_hia_wait4_nochild_once.py), Git blob `1e591c681e139c11ce946e1ec85eb427c6506bc9` (86,961 bytes). The ROOT-owned [request](../request.json) is `f009bfa6f63eae127560b421db616fda56733278` (10,306 bytes); the workflow is `8464ad431a724c59d1b7ddf0ed0b119ebfce94d7` (6,323 bytes). Both identities are fully bound in [plan.json](plan.json). No draft request is executable.

The command accepts only `--repo` and `--output`, selects the one internal `wait4` component, and requires a fresh output directory plus the first workflow attempt:

```sh
/usr/bin/python3 -I -S -B tools/validate_hia_wait4_nochild_once.py \
  --repo "$GITHUB_WORKSPACE" \
  --output "$RUNNER_TEMP/heptakernel-hia-wait4-nochild-ci-8180-01"
```

The workflow pins the complete request with `HEPTAKERNEL_REQUEST_BYTES`, `HEPTAKERNEL_REQUEST_SHA256` and `HEPTAKERNEL_REQUEST_GIT_BLOB`. The 16 selected roles include the runner, parent, exact original ownership/frame helpers, archive/provenance/lock, candidate ABI/source, finite fixture, reference, expected stdout and expected metadata. The runner checks their full identities and checkout modes before use.

## Complete original archive verification

The required disjoint compiler is 853,923 bytes with SHA256 `f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07`. It is a different profile from the hash runner's original compiler.

The restorer validates the complete single XZ stream and every original TAR regular file: **731 files / 54,950,668 bytes**. It rejects unsafe or duplicate members, links, devices, sparse members and unaccounted file data. It verifies every complete SHA256 and original mode, all 22 bootstrap source joins, all 51 qualification source joins, the four saved compiler stages and fixed lock before writing selected files.

It then copies **all 42 bootstrap files / 9,063,145 bytes** into a new preservation tree with mode **0600**, recording the verified original modes separately. A separate execution copy of `bootstrap/compiler-rebuilt-2` gets mode **0500**. These are new copies; the plan does not claim that the old execution scene exists or that its executable modes are unchanged. No historical bootstrap or qualification program is executed.

## Calls, resources and failure retention

The maximum is **two HIA compiler calls, one GCC link and one native invocation**. Each compiler has 120 seconds; GCC and native each have 60 seconds. The outer bound is 480 seconds, with work bounded at 465 seconds to reserve 15 seconds for cleanup. The original child CPU, address-space, file-size and core limits remain fixed.

The runner preserves the exact four ownership functions and three canonical-frame functions, with 12 further original utility/execution functions unchanged. [runner-relation.json](runner-relation.json) contains all 14 literal substitutions and their full inverse. This does not strengthen the original direct-child ownership claim.

The total accounted file-byte ceiling remains 128 MiB, with 32 MiB output reserve. The known input/restoration/copy payload floor is 13,284,838 bytes before the actual six host executables and variable outputs. The fresh host must still pass the full physical-file admission. This accounting is not a filesystem quota.

Every attempted stdin, stdout, stderr, object, image and terminal record is retained. The first failed or unknown subject invocation is never replayed. Earlier successful steps and the first failure stay in the output scene. A report-storage failure is itself an unsuccessful campaign.

## Whole object and linked bytes

The source-derived metadata remains **1,952 bytes**, with two exports and four imports. The original canonical parser verifies the complete object framing and metadata. All **six PLT32 CALL relocations** must have type 4, addend -4, the expected undefined symbol, E8 prefix and zero four-byte displacement. Import call counts must be exactly 2/1/2/1.

Both native exports must locate one common HIA text placement. For each CALL, the checker resolves the unique corresponding C sentinel and verifies the signed32 `S + A - P` result. It reconstructs every HIA text byte: only the six four-byte relocation slots differ from the original object. All 1,952 metadata bytes must agree with both the original object and the fixed source prediction.

Each of the four sentinel functions must have a positive, mutually disjoint span outside HIA, with one complete RX mapping. The finite fixture requires their actual call counters to remain zero. These sentinels supply standalone link targets; they are not the real VFS providers.

The loader check requires nonoverlapping LOAD memory intervals and complete dynamic-table bindings. It verifies all supported runtime relocation write extents, including COPY symbol sizes, and optimized RELATIVE prefixes. Unknown or packed formats, text-relocation flags, incomplete descriptors and writes intersecting HIA virtual bytes or file-mapped HIA/metadata bytes fail the profile. HIA must be RX and the stack nonexecutable.

The independent JavaScript verifier is `2cd3a6a45ec3d5e8871b276e93469a630868f464`. L's final static closure review is `82ed549fa25a4f67fa66e4a8b9f374146e20fd6d`. The two parsers have documented independent format and numeric limits; this package does not claim identical acceptance of arbitrary ELF files.

## Finite expected result and scope

The frozen fixture plans **6,056 returns**, including 6,000 wait cases, and 18,168 whole-root checks over 109,413,752 bytes. The 318-byte expected stdout contains five nonempty text lines and a final LF. The runner requires the complete expected bytes, then parses their fixed ordered fields; the last line is not JSON. The mathematical fingerprint is `2765538c4cecdad3`.

The reference retains the fixed Linux `kernel_wait4` front end with an explicitly empty-child model. It does not execute a real Linux wait syscall or scheduler. ECHILD is conditional on the separately source-bound single-process/no-child policy and supported option/selector scope. Unsupported scope remains ENOSYS.

This standalone campaign cannot close ordinary32 real-provider composition, the separate default90 image, the new complete machine-stack bound, default-bridge promotion, or remaining process lifecycle semantics. The Linux rewrite remains incomplete.

## Preserved source history

The first frozen runner `6428e721a022c9e312f3e7569584ac83b732574e` was never executed. Its complete source, relation and check remain under [history/](history/). L's original finding `4414c3138f1eb83630049843eb549b1aecd5979c` remains preserved in its original review package.

[linked-refinement.json](linked-refinement.json) records the four complete-function changes that resolve the mapping-contract gap and selected conservative profile gates. No actual malformed candidate, runtime overwrite or subject failure was observed. Restoration, ownership, invocation and resource paths are unchanged by that refinement.

The current author-side execution counts are zero for Python, archive restoration, HIA, GCC, native, guest, workflow activation and ref mutation. [source-check.json](source-check.json) records literal/source checks; it does not claim Python AST or bytecode validation. Actual ROOT execution records must be added separately.
