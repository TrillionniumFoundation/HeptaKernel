# Explicit normalized-open disk runtime

This profile links the normalized resident open owner into the real disk-init
runtime and qualifies it with normal disk programs on PC and Q35. It is an
explicit candidate selection. The existing `disk-init-runtime` target, frozen
open provider, historical ABI, original caller source and prior receipts retain
their existing meanings.

## Selection and proof boundary

`tools/build_disk_init_open_normalized_runtime.py` starts from a complete,
independently verifiable runtime101 baseline. It runs that baseline's original
builder in its original source directory with `--verify-only`, then performs a
fresh full 101-object build with the same qualified compiler profiles.

The process-local selection chooses
`src/x86_vfs_open_normalized.hepta` in both places that own an open provider:

- The ordinary 32-object VFS graph's `opening` slot.
- The owned-usercopy 21-provider graph's `openat` slot.

The existing shared-provider gate still requires ten byte-identical complete
objects. The resulting runtime must contain exactly one exported
`vfs_open_syscalls` object, selected by both graphs. Its complete object SHA256
must be
`469a6cbad7fe1f659d8cc383cb4c7f3c51851ca8c3028e4530e633e6dfff9e3d`.

The caller retains its complete HIA and machine code. A separate frame ABI
changes only `providers.vfs_open_syscalls.source` and
`providers.vfs_open_syscalls.source_sha256`. This ensures the frame's provider
metadata describes the source actually linked. The original ABI remains
unchanged. The original frame source validator executes inside the explicit
selection and compares the complete selected ABI with the author output.

No validation function is replaced. The complete native closure, source and
tool identities, physical and call bindings, stack proofs and retained artifact
manifest are still verified by the existing runtime verifier. Selection contexts
restore all five provider/ABI slots on normal completion and on exceptions.
They require an exclusive process; nested whole-runtime selection is rejected.

Before a guest can run, the qualification also compares all 101 native objects
with the verified baseline. Exactly the open owner may differ. The other 100
complete objects, including the usercopy caller, must remain byte-identical.

## Guest programs and complete memory expectations

`tests/disk_init_open_normalized_runtime_support.py` supplies two independent
normal disk workloads:

| Workload | Calls | Behaviors |
| --- | ---: | --- |
| a | 33 | Repeated leading slashes; owned and legacy open; two physical segments for a path; read-only path memory; truncation, append and independent cursors; regular-file suffix and O_DIRECTORY errors; ordinary read/write consumers of the new descriptions. |
| b | 30 | O_CREAT\|O_DIRECTORY before mapped, unmapped, PROT_NONE, partial, unterminated and empty paths; rejection before a full FD table; the retained EFAULT, EMFILE and ENAMETOOLONG behavior for ordinary opens. |

Each workload runs on both PC and Q35, using two memory sizes, ext2 block sizes
and module configurations. A full run therefore requires four fresh boots and
126 real system call returns from one frozen kernel image. User ELF programs,
path bytes and call plans are generated only after the runtime and observation
inputs have been frozen.

The complete memory model reuses the existing owned-open memory simulation
with a private function-global dictionary that selects an independent new open
semantics model. The historical module and its globals remain untouched. The
complete predecessor oracle source is pinned by SHA256. Expectations come from
the disk contents, call plans, loader inputs and Python models; native return
values and allocation receipts do not construct them.

The observer compares complete initial user frames, every predicted anonymous
physical frame including freed pages, intermediate output and register
snapshots, full VFS context, private caller requests and path plans, allocator
metadata and the full VM publication. All descriptors and anonymous mappings
must be released by the end. Refused opens preserve canonical FD/OFD/inode state
and the legacy user page. Private path-capture scratch may change before the
owner rejects an invalid flag combination; that scratch is independently
predicted and checked too.

The original 101-object runtime's existing qualification remains a separate
baseline. This candidate transfers no prior guest execution credit.

## Reproduce

Use the repository's existing qualified compiler variables and qualified QEMU
10.0.13 wrapper/binary. Supply a complete baseline report and a new output
directory. For example, after including
`tools/disk_init_open_normalized_runtime.mk`:

```sh
make test-disk-init-open-normalized-contract
make prepare-disk-init-open-normalized-programs
make disk-init-open-normalized-runtime \
  DISK_INIT_RUNTIME_REPORT=/absolute/baseline/report.json \
  DISK_INIT_OPEN_NORMALIZED_OUTPUT=/absolute/new-candidate
make test-disk-init-open-normalized-runtime \
  DISK_INIT_OPEN_NORMALIZED_REPORT=/absolute/new-candidate/report.json \
  DISK_INIT_OPEN_NORMALIZED_TEST_OUTPUT=/absolute/new-guest-results \
  QEMU=/absolute/qualified/run-qemu \
  QEMU_BINARY=/absolute/qualified/qemu-system-x86_64
```

The makefile can also be used explicitly with
`make -f Makefile -f tools/disk_init_open_normalized_runtime.mk TARGET`.
Set `TMPDIR` to a private directory with adequate space for native compiler
temporaries. Existing candidate output directories are never overwritten by a
fresh build. `--verify-only` verifies a saved candidate report.

`--prepare-only` assembles the disk programs and evaluates the independent
models without running a guest. `--smoke` runs only the first PC workload and
does not grant full candidate qualification. All candidate entry points reject
Python `-O` and `-OO`, because the inherited proof gates require assertions.

## Flag profile and limits

The new comparisons with Linux apply to the declared bounded flag profile:
the previously supported access, truncation, append and close-on-exec bits,
O_DIRECTORY, and the tested invalid O_CREAT|O_DIRECTORY combination. Standalone
O_CREAT remains unsupported; it is tested as a refusal boundary and does not
implement Linux file creation.

O_PATH and __O_TMPFILE remain unsupported. In particular,
O_PATH|O_CREAT|O_DIRECTORY can have a different errno from Linux, whose O_PATH
handling discards creation flags. The candidate's early EINVAL for a combination
containing these unsupported bits is not a claim of Linux error-order
equivalence. No general equivalence is claimed for flags outside this profile.

The remaining semantic scope is documented in `native-vfs-open-normalized.md`:
a two-entry resident regular-file namespace, 63 pathname bytes, repeated leading
slash normalization and regular-file directory refusals. Actual directory
traversal, symlinks, root/dot traversal, mount namespaces and general VFS
replacement remain outside this profile.

A successful four-boot report qualifies this selected runtime and these
workloads. It does not select the default runtime, establish complete Linux
compatibility, replace the existing guest matrix or qualify scheduling/SMP.
`full_linux_acceptance` remains `HOLD`.
