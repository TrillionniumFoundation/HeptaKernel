# Exec pathname component: valid static object graph

The static build compiles the owned pathname/candidate component and its four
real provider objects, then checks the linked ELF as a file. It does not load
that ELF, invoke a subject entry, run an ordinary native admission gate, or
claim runtime qualification.

## Reproduce

Restore the five original admitted compiler profiles into a fresh directory:

```sh
/usr/bin/python3.13 -I -S -B tools/restore_hia_selected_runtime_toolchains_v1.py \
  --profile core --profile kernel --profile views --profile disjoint \
  --profile user-views --output /tmp/hepta-exec-static-toolchains

/usr/bin/python3.13 -I -S -B tools/build_disk_init_exec_path_static_v1.py \
  --toolchain-root /tmp/hepta-exec-static-toolchains \
  --output /tmp/hepta-exec-static-build
```

Both output directories must be fresh and outside the checkout. The selected
toolchain restoration preserves the original catalogs, locks, qualification
reports and source pins. This helper repeats the full original data-only
compiler validators, including the original Core consumer check, before
compiling. Core is admitted but is not executed; it would otherwise be needed
by the omitted native admission gate. Four profiles compile the five objects.

## Graph and checks

| Role | Compiler profile | Export |
|---|---|---|
| New caller | User-views | `native_disk_init_exec_path_capture_v1` |
| Anonymous ownership | Views | `native_disk_init_anon_ownership` |
| Usercopy plan | Disjoint | `native_disk_init_usercopy_plan` |
| Real usercopy terminal | Kernel | `native_disk_init_usercopy` |
| Original pathname stat | Views | `native_vfs_path_stat_root` |

The caller has three imports: usercopy plan, the real usercopy terminal and
pathname stat. The planner imports anonymous ownership. The resulting graph
has five objects and four external call relocations. The original argv/env
capture implementation is retained privately inside the new caller. The
separate thirteen-object capture-prepare consumer is a later caller action;
it is not an imported part of this five-object graph.

The helper uses unchanged production functions for ordinary compilation,
standalone Kernel compilation, terminal public-symbol adaptation, source
binding, compiler qualification, ABI observation and complete linked-text
comparison. Each source is compiled twice with an empty `PATH`, and the two
outputs must match exactly. The three retained usercopy provider objects
must also match the existing production object hashes.

The caller's four User-views records stay in `.hia.uabi`. The ordinary
providers' four records stay in `.hia.abi`. The terminal is identified
separately by its original Kernel source binding and unchanged native text.
No privileged record is relabelled as an ordinary ABI record. The complete
metadata sections and every code byte are compared after applying only the
declared external call relocations. Each target is tied to its provider's
object hash. The linker receives sealed immutable object snapshots.

An execution observer admits only canonical, hash-checked compiler and
tool paths with the required argument shapes. It checks Python's
`posix_spawn` event against the same already-checked subprocess request;
the two observations describe one launch. Generated-library loading,
subject execution through another executable path, and shell execution are
outside this command's scope. No C transport model is linked.

## Recorded result

The retained run in
`validation/exec-path-static-link-v1-20261230/report.json` is
`STATIC_LINKED`: ten completed compilations, one symbol inspection, one
public-symbol adaptation and one link. All five valid objects and the linked
ELF, all raw compilation/link streams, the 265-file source snapshot, the
compiler receipt and the earlier failed attempts are preserved in the
indexed archive.

The linked ELF is 257,840 bytes with SHA256
`452a8a18c7a225a8f0f0e9b6a9ad2823874258e8382eb9cca49b9236ca0ce7c2`.
The ordinary ABI section is 1,376 bytes; the User-views section is 1,312 bytes.
The original compiler restoration receipt was not edited.

Two prior attempts remain failures. The first found a missing original Linux
source lock before compilation. The second stopped at an error in this new
observer: it rejected Python 3.13's normal `posix_spawn` compiler-launch
path. Its old `compiler_invocations: 1` field counted the attempted
`Popen` request; there was no accepted spawn or completed compiler output.
That raw report is retained unchanged. The corrected helper distinguishes
launch requests from completed successful builds.

The artifact is suitable for subsequent read-only ABI and full call-stack
analysis. Static linkage does not establish positive usercopy execution,
pathname behavior, full capture-to-prepare behavior, CPL3 syscall behavior,
live image publication, general execve, or Linux compatibility. The original
ordinary admission helper uses `ctypes` to call generated code and is
explicitly `NOT_EXECUTED_BY_SCOPE` here. Runtime and full-Linux acceptance
remain unqualified.

