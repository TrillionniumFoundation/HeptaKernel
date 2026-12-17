# GCD original-stream pop-boundary observation

This source package preserves the complete original 10,621-byte SMT input and the existing Z3 4.13.3.0 C API library. It adds durable observation between the original queries. It is not a solver result.

## Why this observation exists

The previous whole-input C API child ended with exit code -9 after 50.8079089419989 seconds. The parent recorded timed_out=false; its configured wall limit was 600 seconds. Both captured output streams were empty and there was no final API metadata. These facts do not establish why the process received SIGKILL. In particular, no available cgroup evidence identifies an out-of-memory kill.

The original result remains a separate immutable input, Git 748c6c46bc7f4738944592c78abedcfc1323fd46. The original directory under solver-local-work/gcd is never opened for writing by either new source.

## Exact original commands, one context

The frozen segmentation table contains nineteen consecutive query segments ending immediately after each original (pop 1) newline. The first segment includes the original options, declarations and definitions. The twentieth segment is the original seven-byte (exit) newline. There are still nineteen queries: fourteen expected UNSAT obligations and five expected SAT negative controls.

Every source byte belongs to exactly one segment. Offsets are consecutive, per-segment identities are fixed, and concatenation is checked against the complete original source. No command, assertion, domain, marker, push, pop, check-sat or exit is added, removed, reordered or rewritten.

The driver creates one Z3 context and retains it across all twenty calls to Z3_eval_smtlib2_string. It preserves the original C API bindings, default config creation, error callback, version gate and library identity gate. Z3's official C API documentation states that evaluator state is retained across calls and that the return is the command output. See https://z3prover.github.io/api/html/group__capi.html (Z3_eval_smtlib2_string). This package uses no newer API feature from that documentation.

## What survives an interruption

Before loading the solver, all twenty exact segment inputs are saved. Before each evaluation an fsynced journal record identifies the ordinal and original marker. Immediately after the C API returns, the returned bytes are copied to an exclusive segment stdout file, flushed and fsynced; the same bytes are appended to the captured original stdout stream and fsynced. A per-segment receipt and after-event then record the actual return, API error state and elapsed time.

An engine-start record is saved before the first evaluation. Consequently, a later SIGKILL need not erase already returned query output. A before-event without a matching after-event locates where observation stopped; it does not prove a resource-failure cause or a mathematical result.

The parent preserves partial files and reports a new non-pass separately. No automatic retry is coded. The original whole-input failure is never relabeled as a success.

## Limits and acceptance

The parent retains the exact original limits function: address space 2,147,483,648 bytes; CPU 601 seconds; per-file size 67,108,864 bytes; core size zero. The original whole-child wall timeout remains 600 seconds. The child has an empty PATH and uses the same isolated Python flags. The one original child process and its process group are terminated using the original parent mechanism if the wall timeout occurs.

After a zero exit and all twenty returns, the parent rereads every segment, receipt and output. Both the original-input concatenation and returned-output concatenation must match their complete originals. The library, source, plan and Python are checked again. The unmodified original reader 195d693bdcf40e0d258edfec6e0dff46c5c6c759 then accepts only the exact nineteen original markers and expected results, with no hidden error, unknown or extra output.

The expected successful output inventory contains 73 regular files. This is a planned shape, not an observed result. Solver execution has not occurred as part of preparing this source package.

## Future complexity investigation

The original terminal_factor_divides query includes variable bvurem. Its complexity is currently only a hypothesis. No rewritten query or restricted-domain replacement is included here. If actual per-query observation later identifies a blocker, any algebraic decomposition must independently preserve the original complete 64-bit domain and the original obligation; an incomplete sample or a reduced input range cannot qualify it.

## Reproducibility

source-relation.json contains the complete five driver replacements and ten parent replacements with exact before/after text. Both forward reconstruction and reverse restoration were checked as ordinary text. The original SMT, original reader, original library metadata and original failed result have complete identities in inputs.json. The local execution root is a fresh gcd-smt-recovery-work; the original failed directory remains separate.
