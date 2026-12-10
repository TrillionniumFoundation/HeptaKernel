# Default foundation regression, 2026-12-10

The default `make test` invocation returned **0** in 257.667652 seconds. This is
qualification of its default dependency graph, not complete Linux acceptance.
The original command, exit code, standard output and standard error are retained.
Full Linux acceptance remains **HOLD**.

The log contains 185 Python command lines invoking 123 distinct scripts. These
counts include build and packing commands; they are not 185 independent tests.
The reports and raw command log retain the actual component assertions and guest
controls. They should be used when inspecting a particular component result.

## Source scope

The committed HEAD at invocation was
`6ae923a6a451fb4d2a150358d002448ee59facde`. Optional positional-v2 VFS harness
changes were pending, and later optional diagnostics were integrated during the
run. Consequently this evidence does **not** claim a frozen, clean whole-tree
qualification of that commit or of the later `613c945` candidate. None of the
changed Python scripts appears as a directly executed script in this default
command log; that observation alone is not proof about every indirect import.
The Makefile used was the `6ae923a` version; the four later optional Make hooks
were added only after this invocation completed.

The archive includes the immutable starting committed Makefile, source, tests,
tools, compatibility locks, architecture files, linker files and source patches.
It also retains the subsequent source diff through `613c945`. Generated reports
retain their own object/source bindings. New FIONREAD and positional-v2 optional
qualification has separately frozen evidence and is not inferred from this run.

## Complete retained observations

All 2,966 regular files remaining in the task build directory after completion
are retained, together with all run logs and the source material. There are
4,266 archive members and 299,913,918 uncompressed bytes. The build file count is
an artifact count: it includes auxiliary objects and any earlier retained build
artifacts, not just successful test cases.

The archive is 3,472,640 bytes and is split into two parts. Its concatenated
SHA-256 is `2a4c951b69ed89a115bac1cc8226042f8a7e37e50dcd4b25451bced4b26f0057`.
Every original byte and archived member was reread and checked against its
SHA-256, length and POSIX mode. The manifest and readback report are retained.

Verify the retained archive independently:

```sh
python3 validation/foundation-regression-20261210/verify_evidence.py
```

`pack_evidence.py` records how the original task-local inputs were collected.
It is an evidence collection recipe; its old temporary input paths are not
required for the independent retained-archive verifier.
