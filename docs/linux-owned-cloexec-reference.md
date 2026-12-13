# Independent regular-file CLOEXEC ioctl reference

The raw collector records FIOCLEX (0x5451), FIONCLEX (0x5450), and selected unsupported commands on the pinned Linux 7.3.4 image. This is a Linux reference checkpoint; it contributes no native HIA call or HeptaKernel guest credit.

The accepted campaign runs 222 fixtures and 246 raw ioctl calls on each of the host, pinned PC guest, and pinned Q35 guest. The two pinned guests total 492 calls. Host effects match both pinned machines. The earlier development-only host run remains separate.

## Descriptor observations

Every fixture independently seeds the target and duplicated descriptor's FD_CLOEXEC bit. All four initial combinations are covered. Each command in a sequence records the target and alias F_GETFD values before and after the raw ioctl. Repeated set, repeated clear, set/clear/set, and clear/set/clear are observed step by step.

The duplicated descriptor shares the open-file description. Its descriptor flags remain independent. Every step also records complete F_GETFL values, shared and control cursors, both 144-byte fstat records, all 12,288 controlled backing bytes and the complete file content. File length is bounded to 4096 bytes in this collector.

An invalid-target fixture passes an invalid descriptor to ioctl and separately observes the still-open fixture descriptor. A closed-target fixture closes that fixture descriptor and records raw F_GETFD=-9 before and after. The duplicate alias remains open in both cases. Raw passed, opened and alias descriptor numbers are preserved in the observation stream.

| Fixture family | Fixtures | ioctl calls |
| --- | ---: | ---: |
| Access/status modes and four descriptor-bit combinations | 48 | 48 |
| Repeated and alternating commands | 16 | 40 |
| Ignored null, unmapped and noncanonical arguments | 20 | 20 |
| Independently varied high syscall/fd/command bits | 18 | 18 |
| Invalid/closed descriptor precedence | 48 | 48 |
| Selected unsupported commands | 36 | 36 |
| Closed descriptor with high aliases | 4 | 4 |
| Empty/full file and extreme cursor shapes | 32 | 32 |
| Total | 222 | 246 |

Each execution observes 158 successful ioctls, 52 EBADF returns and 36 ENOTTY returns. The 20 ignored-argument cases include protected/unmapped backing pages and full 64-bit argument values. Their complete backing bytes stay unchanged. High bits of fd, command and syscall number are varied independently, so one truncation behavior cannot hide another.

## Input, provenance and checking

The freestanding C collector receives operations and initial fixture state only. It has no expected ioctl result or post-ioctl descriptor-state oracle. Setup and I/O-shape checks enforce successful fixture construction and recording. Each input record is 144 bytes and includes up to three commands; expected outcomes are computed by the separate Python reader after execution. An independent read-only mapping observes the full backing without remapping the target after ioctl.

The existing Linux source lock authenticates fs/ioctl.c through the pinned commit and Git tree/blob identities. The kernel image, resolved configuration and build report match compatibility/linux-shmem-reference-lock.json. The original FIONREAD collector and its lock remain unchanged.

The checker rejects ten corrupted-observation classes: result, target flags, alias flags, cursor, open-file flags, stat, memory, file content, truncation and trailing data. These readback controls add no execution credit. All 16 source inputs, tool identities, collector ELF, request bytes, kernel and complete saved observations are reread after the accepted campaign. A separate reviewer replayed all 738 accepted observations without new kernel execution.

## Reproduction

    python3 -B tests/linux_owned_cloexec_reference.py --repository <repository> --kernel-build <pinned-kernel-directory> --qemu <qualified-run-qemu> --qemu-binary <qualified-qemu-binary> --output <new-output>

The pinned-kernel directory supplies bzImage, config, and reference-build-report.json from the existing pinned-linux-shmem-reference kernel archive. The qualified QEMU version is 10.0.13. A development-only run may add --host-only; its status is DEVELOPMENT_OBSERVED and it has no pinned guest credit.

    python3 -B tests/linux_owned_cloexec_reference.py --verify-report <saved-output>/report.json

Readback requires the exact original paths recorded in the report. Private originals retain those paths and all complete observation streams. Public counts and hashes are in validation/owned-cloexec-linux-reference/summary.json. General ioctl support, arbitrary file kinds, execve lifecycle and concurrency remain outside this selected reference checkpoint.
