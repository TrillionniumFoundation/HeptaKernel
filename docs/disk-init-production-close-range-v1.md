# Default runtime close_range adoption and the remaining execve boundary

## Result and scope

The unchanged, freshly built default 101-object disk runtime completed eight
real CPL3 runs on QEMU PC and Q35. Each normal disk program issued 41 system
calls. The campaign observed 328 complete returns, 56 close_range calls
(40 successful, 16 rejected with EINVAL), and 16 execve calls returning ENOSYS.

This closes the evidence gap for the existing default close_range route. It
does not close default execve adoption. No successful exec occurred in this
image, and no HIA production source or default build graph is changed by this
campaign. The report keeps default_execve_adopted=false, successful_default_execs=0,
runtime_qualified=false and all_linux_acceptance=HOLD.

The executable is the actual default callback/usercopy/VM/VFS image:
SHA-256 `1df60c9e7f38b8da53ee6a2c58f74d10a603a23f62285adad1df42d042186b2a`.
The retained full `build_disk_init_runtime.verify_runtime` runs before and
after the campaign, and again during saved replay. Its checks are not disabled
or rebound to a different source tree.

## Actual dispatch and missing connection

The observed path is:

1. `arch/x86_64/disk_init_callback_dispatch_boot.S` captures the architectural
   syscall frame and calls `native_disk_init_usercopy_frame`.
2. The default usercopy frame delegates these calls to
   `native_disk_init_vm_frame`.
3. The VM frame delegates ordinary VFS requests to
   `native_vfs_frame_bridge`.
4. `native_linux_vfs_dispatch` routes syscall 436 to the existing
   `vfs_close_range_syscalls` owner. Syscall 59 reaches the unsupported route.
5. The original callback dispatch and finish owners return to real CPL3.

The separate native re-exec fixture's successful CLOEXEC transaction remains
useful evidence for its own owner and virtual layout. It cannot be credited as
a default-runtime success: that fixture uses different code/stack addresses,
an executable-pin lifecycle and a different image publisher.

The existing `src/disk_init_exec_image_plan.hepta` is a suitable retained
component for the next integration. It combines the private FD/CLOEXEC plan,
ELF metadata and layout checks, and five-page private materialization for the
default virtual addresses. Its READY value explicitly does not publish a
live process. A complete connection still needs input capture and vectors,
a private initial stack, real page and return-frame publication, and coherent
executable-pin enforcement across the default file mutation paths.

## Workloads

All variants create two aliases of the same open alpha file and a separate
beta descriptor. They seed a shared cursor at 37 and mark beta CLOEXEC.
The range marking differs as follows:

| Variant | Effective selected range | Flags on descriptors 0, 1, 2, 3 |
| --- | --- | --- |
| a | 0 through 1 | 1, 1, 0, 1 |
| b | 1 through UINT32_MAX | 0, 1, 1, 1 |
| c | 0 through 1, with nonzero upper argument/syscall words | 1, 1, 0, 1 |
| d | 0 through UINT32_MAX | 1, 1, 1, 1 |

The programs check repeated marking, F_GETFD queries, two failed default exec
calls with legacy and owned address forms, shared cursor retention, a
three-byte read through an alias, EINVAL for unknown flags and reversed
ranges, actual close semantics, and reuse of a closed descriptor with clear
CLOEXEC flags. Empty ranges succeed. The last close_range closes all remaining
descriptors before the program enters its own CPL3 pause loop.

Both boards run every variant. Variants a/c use 64 MiB RAM and 1 KiB ext2
blocks; b/d use 32 MiB RAM and 4 KiB blocks, with a retained 1024-byte loader
module. Programs, tokens, module contents and file payloads are generated
after the runtime image and observer inputs are frozen.

## Observation and its limits

QMP only reads, stops, resumes an observation retry when necessary, dumps
memory and quits. It does not inject registers, modify guest memory, patch
the runtime or supply a guest-side completion oracle. The kernel has no
syscall quota or test-completion branch.

The independent model derives physical allocation from admitted loader inputs
and requests. Verification compares all six complete allocated user pages,
all 160 bytes of every returned GPR/flags/selector record, the complete final
9024-byte canonical descriptor/OFD/inode state, the 13712-byte VFS frame
context, VM publication and mappings, immutable kernel text, and the complete
unchanged disk snapshot. Additional unused vector/RWF scratch is checked.

Intermediate flags and shared cursor effects are observed through actual
syscall return records. Per-call full kernel-state snapshots are not claimed.
The ENOSYS calls establish a missing route and state retention at that route;
they do not qualify argv/envp scanning, ELF rejection, successful exec
publication or Linux-compatible exec error precedence.

This profile explicitly records the available QEMU binary SHA-256
`fa552a45c337a88fe71e1e1af9ebace875f30e88685a6986d9406c92efaf44cb`.
It does not claim the older QEMU 10.0.13 binary's pinned gate. The older gate
and its pinned identity remain unchanged.

## Reproduction

```sh
python3 -I -S -B tests/test_disk_init_production_close_range_v1.py \
  --runtime-report /absolute/runtime101/report.json \
  --qemu /absolute/qemu-system-x86_64 \
  --output /absolute/new-production-close-range-run
```

The runtime report, its complete original source/build artifacts and its
qualified toolchains must still be available at the recorded paths.

```sh
python3 -I -S -B tests/test_disk_init_production_close_range_v1.py \
  --replay-report /absolute/production-close-range-run/report.json \
  --output /absolute/new-production-close-range-replay \
  --controls
```

Saved replay reruns the unchanged full runtime verifier and complete memory
observations. It also rejects a false default-exec adoption claim and
independently corrupted actual RAX and R15 return records. It performs no
additional guest execution.

The evidence directory
`validation/disk-init-production-close-range-v1-20261228/` retains the
campaign/replay reports and a byte-indexed capsule. The capsule preserves the
normal disk programs, fixture images, raw memory/CPU/QMP/hardware observations,
frozen input sources and control artifacts. External compiler/runtime
dependencies remain explicit rather than being replaced with prior results.
