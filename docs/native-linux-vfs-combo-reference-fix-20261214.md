# Common-entry VFS comparison: explicit pinned Linux reference

The common-entry and linked-I/O workflow now uses the existing pinned Linux
7.3.4 reference on PC and Q35. Its fixed four-level address expectations
previously ran on the CI host kernel because this workflow omitted the three
`HEPTAKERNEL_LINUX_REFERENCE_*` settings already used by the adjacent Linux-I/O
workflow. Container userspace does not select the host kernel's address model.

The 15-line workflow change adds those settings, validates the retained
reference build before the comparison, includes the reference locks/archive
in the trigger paths, and retains the reference build with the workflow
artifact. HIA sources, user ELF, expected results, controls, compiler locks,
QEMU binary pin and the 30-minute job limit are unchanged. An unavailable
configured reference raises an error; it does not fall back to the host.

## Observed reference-environment difference

The original failed [run 49237269516](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49237269516)
retained artifact `16733185790`. Its 16,393,085 bytes were downloaded and
independently hashed to
`690a0d09fe94f3f3b97279cfba6efd32ca6833f72c931c0a34ca486f3fd22287`.
The extracted original ELF and a fresh build from the unchanged fixture are
byte-identical: 3,839 bytes, SHA-256
`97a2d0639a74a79c7692c1e6ab8bd4ab751c9e9fc3bcf005a4fbd4511c9a6f50`.

The historical environment receipt names Linux `7.0.0-1020-azure` and
advertises LA57. Its actual shmem probe for
`pread64(fd, 2^47, 1, INT64_MAX)` returned `-EINVAL`; the unchanged
four-level fixture expects `-EFAULT`. The same probe on the local Linux
`6.18.64` host returned `-EFAULT`. The exact retained ELF also completed
successfully on that host with the original 37-call prefix and final file
comparisons.

This establishes a concrete mismatch in the reference environment. The
historical SIGILL instruction address and failed assertion were not recovered.
The probe difference is therefore not presented as a measured historical
fault location. The earlier failed run remains failed evidence. Neither an
advertised CPU feature nor a later host pass proves the historical active
paging mode.

## Actual local validation

Before the executor disconnected, the retained original ELF passed the
unchanged reference wrapper on PC and Q35 with pinned Linux 7.3.4. The guest
checks established 48 virtual-address bits, LA57 unavailable, `no5lvl`,
normal child exit zero, 74 prefix comparisons across the two boards, and
the original expected complete file contents.

A separate full invocation of the original
`test-guest-native-linux-vfs-combo` Make target also completed with exit zero:

| Existing case | PC | Q35 | Raw captures per board |
| --- | --- | --- | ---: |
| `ok` | PASS | PASS | 71 |
| `entry-preserve-high32` | DETECTED | DETECTED | 39 |
| `copy-clear-r10` | DETECTED | DETECTED | 48 |

The six HIA guest runs retained both compiled controls. Their two positive
runs recorded 142 raw captures with nonzero high syscall-number bits,
38 native request-copy calls and 38 native Linux-I/O calls. The full
invocation's separate Linux-reference PC/Q35 pair also passed 74 prefix
comparisons. The earlier standalone reference pair is separate and is not
added to the six HIA guest runs. The test reread all 208 frozen functional
inputs.

Qualified QEMU artifact `16722133395` supplied the unchanged launcher and
10.0.13 executable. All 169 manifest files were checked. Binary SHA-256:
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
Pinned Linux image SHA-256:
`52b1ce0eaf4ea3abeb520607170fd0b57c7449a480ae558e71a1695558516e88`.

## Evidence availability and reproduction

[The observation summary](../validation/linux-vfs-combo-reference-fix-20261214/summary.json)
records results returned by the local tools before disconnection. **The
approximately 220 KB report collection and 3,252,692-byte raw archive remained
in local temporary storage when the executor went offline. They were not
uploaded or committed.** This commit contains the workflow, this account and
the minimal observation summary; it does not claim remote custody of those
raw files or independent qualification of the later integration commit.
The executor subsequently recovered with an empty temporary filesystem, so those
local raw files are no longer available. The measured campaign must be replayed
and its new original outputs retained.

The local raw archive's observed SHA-256 was
`28be1a0f9502f7c200f3298a784d5bb09a41adc09091db5d1a19704c4cec1c5c`.
This recorded digest does not substitute for the unavailable bytes. The
original failed CI artifact remains separately identified above.

For durable qualification, run `native-linux-vfs-combo.yml` at the integrated
commit. It reproduces the existing Core, kernel, SYSCALL and borrowed-view
compiler locks, extracts and validates
`validation/pinned-linux-shmem-reference-20261210/kernel-build.tar.xz`,
sets the three explicit reference variables, and invokes the original Make
target. Require both reference boards, all six HIA guest results and the
original compiled controls, then retain the resulting full workflow artifact.
The workflow now includes the reference build and its hidden configuration
file in that artifact.

This change replaces the comparison environment. It changes no target image
and adds no general faultable user copy, complete Linux ABI or full HIA
kernel acceptance. Whole-Linux acceptance remains **HOLD**.
