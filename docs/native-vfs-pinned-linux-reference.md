# Explicit Linux reference for canonical VFS guests

Canonical VFS guest campaigns can select the retained Linux 7.3.4 reference
instead of executing their comparison ELF on the development host. The
selection fixes the Linux image, configuration and four-level virtual address
profile. Existing HIA syscall results, descriptor models, negative controls
and executable bytes remain the comparison criteria.

This closes a reference-environment dependency for these selected campaigns.
It does not make an arbitrary host kernel equivalent to the HIA profile or
complete the Linux rewrite. Full Linux acceptance remains `HOLD`.

## Explicit selection

Extract and validate the already retained reference build:

```sh
python3 -I -S -B tools/prepare_linux_shmem_reference.py \
  --output build/pinned-linux-shmem
export HEPTAKERNEL_LINUX_REFERENCE_BUILD="$PWD/build/pinned-linux-shmem"
export HEPTAKERNEL_LINUX_REFERENCE_QEMU=/usr/bin/qemu-system-x86_64
export HEPTAKERNEL_LINUX_REFERENCE_QEMU_BINARY=/usr/bin/qemu-system-x86_64
```

All three environment variables must be present, nonempty and absolute when
this backend is selected. A partial configuration fails before the comparison
workload runs. With all three variables absent, the existing host backend
remains selected. A launcher script is supported; `QEMU_BINARY` identifies the
actual emulator ELF separately.

The extractor accepts exactly the 15 retained build artifacts and the build
report from `validation/pinned-linux-shmem-reference-20261210/kernel-build.tar.xz`.
It then runs the existing strict validator, which binds actual file bytes,
source identity, resolved configuration and build receipt to the published
lock. It neither compiles a replacement kernel nor installs dependencies.

The reference image SHA-256 remains
`52b1ce0eaf4ea3abeb520607170fd0b57c7449a480ae558e71a1695558516e88`.
The resolved configuration SHA-256 remains
`b5167a1cdc58ca93a1bb107249bb594a03c92f437e3dbea685945e29766c15a8`.
The source/build qualification is described in
[the pinned shmem reference](pinned-linux-shmem-reference.md).

## Preserved comparisons

[`linux_vfs_exec_reference.py`](../tests/linux_vfs_exec_reference.py) runs each
supplied executable on both PC and Q35 using the existing freestanding Linux
collector. The CPU is `qemu64,la57=off`, and Linux receives `no5lvl`. The runner
checks the actual guest CPUID observations and command line, including 48
virtual address bits and the absence of LA57.

For each board, the wrapper checks:

- All 37 original prefix results and the exact raw argument words against the
  caller's unchanged expected tuples.
- The original model's complete open-FD map, CLOEXEC bits and shared cursors
  after every prefix operation, plus all closed-FD observations.
- The complete pre-exec alpha snapshot through FD 6 and beta snapshot through
  FD 2, including zero padding in the 4,096-byte observation buffers.
- Successful entry into the supplied ELF, normal child exit with status zero,
  the unchanged executable bytes and the complete expected final beta bytes.

The common high32 wrapper explicitly supplies its original high32 mask for
every prefix operation. The supplied ELF retains its own high32 selectors.
Collector setup, descriptor-observation calls and the final exec transport use
the collector's ordinary syscall numbers; the 37-operation high32 claim does
not include those auxiliary calls.

The shared status-flags workload additionally checks every prefix `F_GETFL`
observation against its existing independent model on both boards. Its final
beta expectation still comes from the complete original workload history.

Expected prefix results are never serialized into the collector input. These
legacy workload ELFs do contain their own existing assertions, so their
reports explicitly set `subject_contains_assertions` and
`guest_expectations_embedded` to true. The ordinary observation-only collector
qualification retains false for those fields. Neither reference path executes
the supplied ELF on the host.

## Workflow coverage and remaining scope

`native-vfs-unified-router.yml`, `native-linux-vfs-preadv2.yml`,
`native-vfs-exec-io-syscalls.yml`, `native-vfs-exec-pio-syscalls.yml`,
`native-linux-vfs-io.yml` and `native-vfs-unified-replace.yml` explicitly
select this backend and validate the retained build before running comparisons.
They retain the reference build, including its `.config`, with their runtime
artifacts. No existing test step, expected result or compiled control is removed.

The common adapter covers the PIO, unified-router, descriptor replacement,
vector I/O, positional-vector, positional-v2, FIONREAD, direct-write, dense-seek,
close-range, descriptor-query and legacy-open guests that call the common
canonical wrapper. The separate status-flags wrapper selects the same backend
while preserving its additional status-flag assertions.

The [scalar matrix integration](native-linux-reference-matrices.md) separately
selects the same pinned VM for the complete positional matrix and sequential
error-order cases. It preserves every original native result and byte/state
assertion. Ordinary mapped-buffer sequential comparisons continue to use their
existing development-host path. Selecting this backend does not establish that
every workflow has completed successfully on GitHub; local campaign results
and actual remote workflow conclusions are separate evidence.

Each aggregate reference report records both board report paths and hashes.
Each board report retains the actual kernel/tool identities, complete prefix
observations, pre-exec snapshots, final file bytes, child status and VM output.
The enclosing HIA campaign continues to freeze and reread its source inputs,
production objects and tools independently.
