# Static compiler timeout evidence retention

The original ordinary compiler helper calls `subprocess.run(..., timeout=60)` and writes captured streams only after the call returns. A `TimeoutExpired` exception therefore bypasses those writes. The original combined builder retained only the exception representation.

The repair saves the available exception byte streams, command argument vector, and timeout, preserves the distinction between unavailable and empty streams, re-raises the original exception, and retains `FAIL`. Partial timeout diagnostics never count as completed compiler output. Compiler limits, allowed commands, source contracts, ABI checks, and rel32 binding are unchanged.

The same regression was actually run before and after the repair. Before: all five timeout data cases failed because `timed_out_process` was absent; the non-timeout control passed. After: all six cases passed, including non-UTF8/NUL diagnostic bytes, empty streams, unavailable streams, and the original exception identity. These are inert Python exception data injected at qualification to exercise the actual builder failure/finalization path. No compiler or generated native subject ran, and no actual compiler timeout is claimed.

The archive retains the original builder and regression source before and after, every case report, original stdout/stderr and invocation records, partial byte streams, the unchanged old compiler helper, workflow and documentation inputs, the success-path AST equivalence check, and YAML/Bash/Python syntax checks. All archive member bytes and modes were read back and compared. A temporary ENOSPC while saving a source-equivalence report is retained, including its original partial file; subsequent recording succeeded without rewriting the regression inputs or results.

The new checker must use the new builder source pin, while the already-started d603d4ef CI run keeps its original sources and checker. This evidence does not qualify a runtime stack, callback, live exec route, native execution, guest, or Linux compatibility.
