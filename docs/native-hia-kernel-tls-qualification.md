# Kernel TLS producer qualification

## Status and scope

This is an authored qualification program. The new producer has not yet passed this program. A prior kernel-buffer result and a prior base-only terminal result do not qualify this profile or its selector-clear operations.

The producer uses the fixed Hepta revision `565ee9bb13c06e6aaf748611747617379b76c4c2`. Its seed is the previously qualified kernel-buffer compiler, checked against the existing experiment and its complete compiler source. No released compiler, source, lock, checker or capacity is edited.

## Invocation

Run `tools/bootstrap_hia_kernel_tls.py` with:

- `--upstream`: the clean, pinned Hepta checkout.
- `--producer`: the qualified kernel-buffer native compiler.
- `--kernel-compiler`: the original native kernel compiler named by the existing kernel lock.
- `--output`: a fresh output directory.

The program authors Core HIA through the isolated overlay, then produces four successive native compilers with an empty PATH. Their complete output bytes must be identical. It retains every input, stdout, stderr and command receipt. A candidate compiler digest is measured from those outputs; this program does not invent or freeze a release lock.

The unchanged limits are 192 functions, 2,048 blocks, 11,000 instructions, 16,000 relocations, 128 exports, a 2 MiB workspace and a 1 MiB source/output bound.

## Required predecessor preservation

The new compiler must preserve all 35 original privileged operation objects under the established supported selector header, plus the two original selector-read objects. Each comparison is over the complete object and the original kernel objects remain checked against the released fixture hashes.

The original kernel header has a separate per-fixture compatibility comparison. For all 35 sources, the pinned qualified kernel-buffer predecessor is invoked with that original header; its actual result must be either success with an ELF object or refusal 2 with empty stdout and stderr. The new producer must match each observed return code and every output byte. All 35 rows record the original-kernel object, qualified-predecessor behavior, new-producer behavior and whether the predecessor differs from the original kernel. No header case is skipped and no unsupported predecessor behavior is silently promoted to compatibility.

The original Core accepted and refused cases retain their result and complete bytes. All 27 predecessor typed buffer objects retain their complete contract-7 objects, and the seven prior typed refusals remain refused. These objects are compiled for equality; they are not executed by this preservation step.

## New-profile observations

The new contract-8 profile runs 27 ordinary subjects with 745 normal host calls: the established buffer shape, mixed scalar/view, all thirteen six-word register layouts, scalar-normalization and void-return cases. All pointers refer to fully allocated roots with complete guards. Every original object, loaded text, metadata section and synchronous stack proof is bound before calls and reread afterward. A pure-data replay reconstructs every observation; replay makes no subject calls.

The ordinary load path rejects decoded privileged or segment-register instructions before loading any shared library. The two new selector-clear subjects have a separate compile-and-bind-only path, which never loads them. Each exact emitted sequence is anchored to decoded instruction boundaries:

- FS: `31 c0 8e e0`.
- GS: `31 c0 0f 01 f8 8e e8 0f ae f0 0f 01 f8`.

The full GS sequence has no memory access, call, branch or stack change between its two SWAPGS instructions. The static observer does not infer NMI exclusion, CPL0, GS authority or task identity from those bytes.

Source refusals cover old headers attempting either new operation, non-void results or operands, missing effects and the typed export boundaries. The qualified predecessor compiler must also reject the new header. Refused sources are compiled only; no refused or modified subject is executed.

## Stack and evidence

The independent `check_hia_kernel_tls_stack.py` retains the original fixed 65,536-byte synchronous limit, three-times margin and 4,096-byte reserve. It includes caller return debt and parses every reachable direct call. The canonical and prior typed checkers are separately pinned and unchanged.

The deterministic source manifest is an AST import closure plus explicit non-Python dependencies and all existing toolchain locks. Every actual imported project or upstream Python module must be in that closure. Upstream paths take precedence over project paths when the checkout is nested. Every current and saved source is reread; an exact retained artifact set prevents omitted or extra evidence files.

`verify(report_path)` recomputes source, object, full metadata/text, emitted sequence, stack, refusal, preservation and observation bindings without rerunning a subject or compiler. `validate_compiler(output_directory)` returns the measured compiler only after this verification.

## SET terminal builder

`tests/x86_tls_set_commit_build_support.py --compiler-report <producer-output>/report.json --output <fresh-directory>` accepts only the new producer report. It performs two identical native compiles of the original SET source, binds contract 8/effect 62, links the complete original object and measures its full reachable synchronous stack. Its report is `COMPILED`, with zero subject, host-privileged and guest calls.

The selected-selector-zero restriction of the older base-only terminal is not used as evidence for the new setter. Actual normal CPL0 qualification must still establish valid selector clearing, preservation of the unselected state and active kernel GS, complete receipt behavior, and the full fixture call path. Neither compilation nor producer qualification connects syscall 158, updates a task cache, consumes a plan or establishes an asynchronous hardware transaction.

## Retained first-attempt failure

The first qualification attempt at source `65944e5cdcc243e59adcc38ecbe939a61c4684d4` stopped before subject calls because its additional original-header assertion incorrectly demanded the original kernel's accepted behavior from the already qualified buffer producer. Root retained the failure and separately measured the 244-byte cas64 fixture: the original kernel returned 0 with an 848-byte object, while both the existing buffer producer and the new producer returned 2 with empty stdout/stderr.

The failed attempt had produced four identical 928,263-byte native compilers, SHA256 `ced6970f6a1b21a1191015a9df66bce0d00f576bb4e91464e59b535fac0e3dea`. That partial result is not a completed qualification. The follow-up observer preserves the strict 35 supported-header object gate and compares every original-header case to its actual qualified predecessor. Compiler source, native lowering, capacities, old locks and the first failure evidence are unchanged. A new full run is required.

## Retained ordinary-instruction observer failure

The follow-up `261f15f45cd7a623cd4289eef24da8aaa14b5276` passed four identical native generations and the preceding old-object/header comparisons, then refused the first new ordinary probe before loading it because the host-only instruction observer omitted CLD. It still executed zero subjects or guests.

Root independently decoded all 27 already qualified predecessor ordinary libraries without calling them. The only operations absent from the new ordinary whitelist were exact CLD `fc` with no operand, exact LEAVE `c9` with no operand, and exact REP STOSB `f3aa` decoded as `stos BYTE PTR es:[rdi],al`. The revised observer accepts only those complete encodings and operands. REP is not generally admitted, and the implicit ES of this exact STOSB does not authorize other segment operations. The existing Analyzer must already have proved each complete canonical frame before LEAVE reaches this observer. All original privileged/segment/control refusals remain in place; this change adds no execution probe and modifies no subject or compiler bytes.
