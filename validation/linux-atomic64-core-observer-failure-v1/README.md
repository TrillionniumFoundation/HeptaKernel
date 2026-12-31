# Atomic64 core observer failure handling

This packet records a narrow observer repair. The complete successful atomic64
core Linux comparison remains in
[the original CI capsule](../linux-atomic64-core-ci-52979265949-v1/README.md).
Its reports, sources and counts are unchanged.

## Code change

The source baseline is commit
`02d30815b01161be8d8102f56dcf3a9b675f3f71`.
The old C and Python Git blobs are respectively
`0dc2049432c8cd9eead047f4ca503e9f6f5298a3` and
`db5f1d25fb7e2a34e2be926460c29125fea9d9df`.

The C transport now includes stdlib.h and calls _Exit(126) immediately when
pthread_join returns an error. Returning from launch in this state could let
still-running threads use its stack arguments or the caller's stack shared
state. Gate destruction and normal return now occur only after successful
joins.

The Python observer records null subject/reference totals and known=false as
soon as its native worker has actually started. Missing terminal records
retain this state. A known terminal record supplies actual totals. An unknown
terminal record retains any completed returns separately as partial counts,
while the totals remain null. Failures before Popen succeeds keep the truthful
known zero.

The exact two-file change is [fix.patch](fix.patch). The original source
snapshots and both tested versions are included in the controls inputs.
The functional matrix, arithmetic, function dispatch and successful join path
were not changed.

## Actual bounded controls

[controls-r2/report.json](controls-r2/report.json) is the successful report.
Both observer executables include the complete corresponding transport and
the five exact original Linux headers, with the driver's unchanged userspace
transport headers. The selected function pointer is an independent owned stub,
never a HIA export or a Linux oracle.

Each process starts eight real pthread workers. The injected join wrapper waits
until all eight are inside a stub that never returns, then returns EINVAL.
The original transport returned EINVAL with those workers still live; the
harness immediately exited 7. The fixed transport exited 126 on the first
join error and never reached the harness continuation. The blocked workers
never resume into expired transport stack storage. Both processes are bounded
by an external five-second timeout. Both observed zero selected stub returns.

The exact AST-extracted Python run helper was also checked with real
stdlib-only child processes. The original helper left zero totals after a
child exited 126 without a terminal record. The fixed helper retained null
totals and known=false for missing records after both exit 126 and exit 0.
A real missing-executable Popen failure retained known zero.
Three separately labelled synthetic metadata controls check known PASS,
known FAIL and partial unknown terminal-count propagation. Their numeric
fixtures are not execution counts or Linux qualification evidence.

The final controls made two host C compilations, two observer process
executions and three stdlib-only child process executions. HIA compiler
invocations, HIA calls, Linux oracle calls and guest executions were all zero.
This packet establishes observer failure behavior only.

## Preserved unsuccessful preparation

[controls-r1/report.json](controls-r1/report.json) remains FAIL. Its sole host
C compilation rejected the initial nonreturning stub because -Werror required
an explicit unreachable marker in its non-void function. No observer process
or subject was started. The second harness adds __builtin_unreachable() after
the infinite loop; the full transport and original headers were unchanged.
The complete first stderr and first harness are retained.

Across both attempts there were three host C compilation attempts, two
successful observer builds, two observer process executions and three
stdlib-only child executions. No HIA or Linux functional campaign was rerun.

The executor's first temporary preparation directory was lost before any
control execution. The two repaired source blobs and diff had already been
created and read back from Git. The subsequent independent preparation used
those same frozen bytes and the original pinned headers from Git.

## Files and reproduction

The packet includes the complete original and fixed source inputs, all five
original Linux headers, four unchanged userspace transport headers, both
harness versions, both compiled observer executables, all command argv and
stdout/stderr, helper snapshots, terminal metadata fixtures and raw tool
invocation receipts. publication-manifest.json records each path, byte count,
SHA-256, Git object identity and Git mode.

From this directory, use a fresh writable output directory outside the packet:

```sh
python3 verify_observer_failure.py \
  --before-c controls-r2/inputs/before_c.c \
  --after-c controls-r2/inputs/after_c.c \
  --before-python controls-r2/inputs/before_python.py \
  --after-python controls-r2/inputs/after_python.py \
  --linux-reference controls-r2/inputs/linux-reference \
  --harness pthread_join_fault.c \
  --output /tmp/atomic64-observer-failure-fresh
```

This command compiles and runs only the two observer harnesses and the small
stdlib child controls. It does not load an HIA library or execute the original
Linux function wrappers. The runner rejects optimized Python execution.
