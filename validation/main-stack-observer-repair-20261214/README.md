# Main stack-observer repair

The [inventory](inventory.json) binds the six-file repair at a8dad105, the original
[186 failure](../hia-compact-main-186-failure-20261214/README.md), the fresh
[released compact success](../hia-compact-isolated-stack-ci-20261214/README.md),
[typed-buffer CI success](../kernel-buffer-isolated-stack-ci-20261214/README.md),
and [complete local typed-buffer archive](../kernel-buffer-isolated-a8dad-local-20261214/README.md).

The canonical checker is restored exactly. The typed observer is separately
imported and byte-bound; the original lock, compiler and stack policies remain
unchanged. The root reviewer read all 42 CI/failure evidence files, checked their
manifests, compared both success logs against the original GitHub API bytes, and
compared the actual complete candidate lock against the released file. The
local archive retains 672 original files and has complete roundtrip readback.

The full runtime workflow now preserves its running workflow/ref job when new
pushes arrive. Its commands, assertions and timeout are unchanged. The 87-object
runtime remains the default. This repair's exact new main commit still needs
its own integrated runtime result; a8dad component passes are not relabelled as
that result. The 98-object candidate remains separate. Full Linux acceptance is
**HOLD**, with all 17/422/347 whole-system/syscall/source-family obligations pending.
