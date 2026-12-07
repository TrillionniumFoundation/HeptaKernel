# Bounded VFS with native SYSCALL capture

This integration is work in progress. The selected upstream capture compiler and
bounded readv/writev implementation already have separate qualification records;
this document does not claim that the new combination has executed yet.

The new configuration points LSTAR directly at the qualified
`hepta.hia.program.syscall.v1` export. Its native SWAPGS/GS stack exchange captures
all fifteen GPRs plus the synthetic five-word user-return frame. A dedicated
supervisor-owned GS descriptor belongs exclusively to this single BSP execution.
The IRQ/RF/e1000 descriptor ABIs are not shared.

`src/x86_vfs_syscall_context.hepta` initializes the descriptor and KERNEL_GS_BASE
only after checking the bounded owned-storage geometry, live IF/DF and FSGSBASE,
MSR configuration, initial GS bases and empty descriptor. In callback mode it is
read-only and verifies the live GS pair, raw frame address and restored stack
slot before the adapter or VFS dispatch can run. The boot fixture owns mappings
and a 256 KiB kernel stack; numeric range checks do not prove memory ownership.

`src/vfs_syscall_capture.hepta` consumes exactly 168 bytes: one expected return
RIP followed by the native 160-byte frame. It accepts the existing VFS profile's
user code interval, CS/SS, RFLAGS=0x202 and RSP=0x602000, including the independent
RCX/RIP and R11/RFLAGS copies. On admission it produces the existing 176-byte
return-constructor request (result initially zero) and 128-byte capture
(fifteen existing VFS fields plus user RSP). A refusal leaves both outputs
unchanged. The private input and both outputs must be owned, mapped and disjoint.

The callback preflights the full return constructor before dispatch. It then
uses the existing canonical VFS owners, writes the result into the constructor
request, reconstructs the selected frame and returns its lower-half address to
the native capture terminal. The terminal revalidates that frame before loading
RSP, restoring GPRs, SWAPGS and IRETQ. Ordinary syscall errors remain ordinary
results. A fatal entry/return guard failure is not a resumable errno path; a
fault deliberately introduced after dispatch does not undo the completed file
operation.

The scope remains one exclusive owner, one captured 4096-byte user I/O page,
finite RAM files, existing iovec and FD/OFD limits, no task/TLS switch, no nested
IRQ/NMI entry, and no physical-hardware claim. Full Linux acceptance remains
HOLD. Fixed boot, callback coordination and independent observation remain
assembly and are not counted as HIA.

The descriptor and selected frame must not overlap the active callback/capture
stack or each other. The selected frame remains stable during native guards and
restore; it must not alias scratch space written by PUSHFQ or CALL. Returning
the original capture frame is permitted by SCE, but this VFS adapter instead
uses a distinct static frame. Linker span checks bind these ownership
preconditions; geometry admission alone is not an alias or mapping proof.
