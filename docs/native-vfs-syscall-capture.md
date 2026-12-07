# Native raw SYSCALL entry in the canonical VFS guests

The `HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE` configuration connects the separately
qualified `syscall.v1` terminal directly to six existing canonical VFS guest
programs. LSTAR points to the native HIA export itself. The legacy
`gopen_entry` capture and its SYSRET return are excluded from this
configuration. The callback reaches the same native owner objects and the
same independent user programs as the original VFS campaigns.

This is a bounded single-BSP composition. The assembly callback still
coordinates VFS calls and records independent observations. Initial mode
transitions, task/memory ownership, fault observation, general syscall
dispatch, interrupts/NMIs, SMP, TLS migration and full Linux compatibility
remain separate requirements. Full acceptance stays **HOLD**.

## Native work on the actual path

1. The unchanged kernel-profile `x86_syscall_setup` installs STAR, FMASK,
   LSTAR and EFER. The setup observer binds LSTAR to the new raw export's
   provisioned supervisor alias and independently reads the actual MSRs.
2. New `x86_vfs_syscall_gs` checks the supplied static descriptor, callback
   and stack geometry, descriptor values, IF=0 and initially zero user/kernel
   GS bases. It then writes IA32_KERNEL_GS_BASE with a typed native HIA MSR
   instruction. The observer reads both GS bases back before user entry.
3. The existing qualified raw HIA export executes SWAPGS, exchanges the user
   stack with the GS descriptor, captures every integer register and the
   five-word return frame, checks that frame, and calls the ordinary callback.
4. New Core v8 `x86_vfs_syscall_frame` checks the complete captured frame and
   converts it to the VFS transport's named-register layout. The original
   native VFS owners perform their existing namespace, inode, OFD and byte
   transformations. A second adapter call publishes only the resulting RAX
   into the captured frame.
5. The original raw terminal checks the selected frame again, restores every
   GPR, executes SWAPGS and returns through native IRETQ.

The boot object's disassembly must contain no SWAPGS, IRETQ or SYSRETQ and
must not define `gopen_entry`. Its one assembly WRMSR is the existing 32-bit
long-mode bootstrap operation. Every complete native text section is bound
to both the linked ELF64 and the executed Multiboot image.

## Frame adapter contract

The ordinary six-register ABI is `f0(request, saved, frame) -> u32`, with a
pointer and byte length for each borrowed buffer. The buffers must be mapped,
stable and nonoverlapping under one exclusive owner. These are caller
preconditions; buffer length checks do not establish provenance or alias
freedom.

| Buffer | Exact length | Meaning |
|---|---:|---|
| request | 16 | Little-endian operation and syscall result |
| saved | 128 | Existing 15-register VFS layout followed by captured user RSP |
| frame | 160 | Actual 15-register/five-word raw terminal frame |

Operation zero copies the frame into `saved`, preserving every frame byte.
Operation one preserves `saved` and changes only the frame's RAX word to the
supplied result. The request is always read-only. Before either operation,
the adapter checks exact extents, the operation, full CS/SS values, lower-half
RIP/RSP, allowed/required RFLAGS, RCX=RIP and R11=RFLAGS. Rejection changes
neither output buffer. Statuses 1 through 6 identify those checks in order.
This adapter does not claim that a frame accepted from an arbitrary caller
was actually created by SYSCALL.

The active composition uses its original synchronous capture frame at
`stack_top - 160`. Its callback stack grows below that frame. A static,
16-byte-aligned descriptor lies outside the entire 256 KiB callback stack;
the linker and host observer independently check all actual spans. The
descriptor must remain exclusively owned and mapped throughout entry and
return. The existing guest programs start with zero GS bases and use the
same user context across calls; TLS/context replacement is not tested here.

## Qualification

The native adapter oracle independently names the register layouts. It checks
random register values, all flag-bit perturbations, selector/address limits,
binding errors and malformed sizes. Guarded subprocess calls place each
buffer against both inaccessible page boundaries and make every unchanged
view read-only. Compiled HIA source controls must produce a distinct object
and fail the unchanged oracle.

The guest campaign builds the six original open, positional-I/O, seek,
truncate, descriptor-replacement and truncating-open profiles, including all
their existing compiled-source and coordination controls. The unchanged host
Linux comparisons run again, retaining existing policy exclusions and
older-host open-error-order differences. Each profile runs on PC and Q35.
The host additionally compares every actual raw capture, named-register
adaptation and selected return frame against the independent user scenario.
Actual user checks verify returned registers, arguments, stack canaries and
data; QEMU's interrupt trace must reach the exact expected terminal CPL3 UD2.

New composition controls refuse an unaligned descriptor before user entry
and compile deliberately incorrect register/result adapters. These must
produce their declared real guest failure, with complete records and normal
QEMU debug exit. Timeouts and absent output cannot establish control
detection. The original direct deleted-CLD emulator blind spot documented in
`native-syscall-capture.md` remains unchanged.

Every legacy profile is preprocessed with the new macro disabled and compared
to its base-commit source. The outputs must be identical. This is separate
from the actual new-path guest executions; it preserves the existing
qualification configurations without adding execution credit.

## December 7 local execution receipt

The complete local campaign passes **130 real PC/Q35 guest runs**: 124 runs
cover all six existing profiles and their controls, and six runs exercise the
three new composition controls. The existing-profile runs capture 2,582 raw
frames and complete 2,580 native returns. The two-call difference is the
existing `accept-overflow` seek control: on each board its full-state observer
rejects before constructing the last return. The new adapter controls add
four separately recorded captures/returns; the two malformed-descriptor
controls refuse before user execution.

| Existing profile | PC + Q35 runs | Captured frames | Completed native returns |
|---|---:|---:|---:|
| Open and shared inodes | 28 | 466 | 466 |
| Positional I/O | 30 | 420 | 420 |
| Shared seek cursor | 12 | 236 | 234 |
| Truncate | 16 | 324 | 324 |
| Descriptor replacement | 16 | 528 | 528 |
| Truncating open | 22 | 608 | 608 |

The independent frame suite passes 759 ordinary native cases, 1,518
protected-page calls and five compiled source controls. Its Make invocation
reruns the same scope; those counts are not additional semantic coverage.
All six existing Linux host comparisons execute. The truncating-open oracle
records 86 matching results and three older-host error-order differences;
those differences receive no matching credit. Other existing explicit policy
exclusions also remain intact.

An earlier development guest build omitted inherited positional-I/O flags
from the seek profile. Its actual pread returned `-ENOSYS`, and the host
correctly failed the campaign at call 16. The builder now includes the
complete inherited profile chain, and the final full campaign executes the
positional operations. The failed report/log/guest originals remain in the
evidence archive and receive no PASS credit.

Full original objects, images, logs, binary observations, source snapshots and
reports are retained in `validation/native-vfs-syscall-capture-20261207/`.
This receipt describes local execution; a queued GitHub workflow is not a
passing CI result.

## Reproduce

After the ordinary, kernel and syscall-capture toolchains are prepared:

```sh
make test-vfs-syscall-frame \
  HEPTA_COMPILER=/absolute/path/to/core-compiler/native-compiler
make test-guest-native-vfs-capture \
  HEPTA_COMPILER=/absolute/path/to/core-compiler/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/path/to/syscall-compiler \
  QEMU=/absolute/path/to/qemu-system-x86_64 \
  NATIVE_VFS_SYSCALL_CAPTURE_OUTPUT=build/native-vfs-syscall-capture-fresh
```

The output directory must be new. When QEMU is a launcher, also provide
`QEMU_BINARY` identifying the actual emulator ELF. Reports retain source,
compiler, execution-tool, object and image identities and reread them before
PASS. No whole-system gate or complete syscall obligation is closed by this
bounded composition alone.
