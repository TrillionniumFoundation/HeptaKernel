# Runtime101 current guest admission repair

Fifteen current guest-test entry points called the full runtime verifier, which
requires the 101-object callback-dispatch image, and then required an obsolete
100-object inventory. No runtime could satisfy both checks. This patch changes
only those current-entry counts to 101 and retains every other admission clause,
including the frozen 64-object VM predecessor checks.

The ioctl/cloexec test also recorded a literal 82 objects after discarding its
large verified native record. It now captures the verified current count before
that pruning and writes the captured value to its receipt.

## Regression evidence

The new tests invoke the actual fifteen main functions with a controlled
verified-result fixture. They stop at the first output-directory creation,
before any external execution. All fifteen accept 101 at that boundary and
refuse 100 and 102. One extra invocation evaluates the actual cloexec report
expression using the actual main frame's locals.

The unchanged sources with these tests fail. Fixing only the count gates leaves
the independent receipt assertion failing with 82 != 101. The complete patch
passes all 31 tests: the original 28 plus three new regression methods, with
46 current-main boundary invocations. These are CLI regression tests with zero
native calls and zero guest boots; they do not replace the hardware matrix.

The patch was also applied to the active runtime checkout and rerun successfully.
All 553 runtime build-input identities were checked before and after and remained
unchanged. Source-level current guest-entry repairs therefore do not alter the
native image under construction.

## Reproduce

    python3 -I -S -B tests/test_runtime_callback_dispatch_consumers.py

The saved reports retain the failure-to-pass sequence, exact source identities,
commands and log identities. Actual PC/Q35 qualification is a separate gate.
