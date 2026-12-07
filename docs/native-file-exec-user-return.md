# Full native user return after real file-backed exec

The [argv/envp extension](vfs-exec-vectors.md) adds a dynamic startup-stack
workload to this same publisher and native return path. The original evidence
described below retains its single-argument bytes; current source changes
require fresh functional executions and record historical image differences.

The [three-exec native return campaign](native-file-reexec-user-return.md)
extends this path through alpha, beta and alpha again, including the first
complete backing-bank reuse cycle. Its evidence is retained separately from
the historical single-exec checkpoint below.

The file-backed exec fixture now supports the same qualified HIA full-user-frame
return as the canonical VFS and anonymous-memory paths. Its existing native
loader publishes new code, data and stack mappings, CLOEXEC changes and the
executable pin; the common caller then constructs the full register frame and
invokes the typed IRET terminal. The new ELF executes through that native
return. No loader algorithm or executable payload was replaced for this
integration.

The selected assembly observer contains zero IRET and zero SYSRET sites.
Initial CPL3 entry and SYSCALL MSR setup remain the existing typed native
operations; the only remaining assembly WRMSR is the 32-bit long-mode
bootstrap. The raw capture, bounded loader coordination and independent
observers remain explicit assembly. There is no native SYSRET claim.

## Successful exec consumes the published context

Ordinary syscall returns use the captured RIP, flags and user stack. Successful
exec publishes a different user RIP and RSP through the existing
`gopen_saved+104`, `gopen_saved+112` and `gopen_stack_exchange` fields. The
common return adapter reads those dynamic fields. It neither assumes the old
return address nor hardcodes the ordinary 0x602000 user stack.

The real file publisher's successful receipt supplies entry 0x4000b0 and
initial stack 0x601f40. The new program checks argc, argv, auxiliary-vector
values and BSS, then pivots to its ordinary syscall stack and completes its
original descriptor, cursor, file-content and text-busy checks. Failed exec
attempts return their exact errors to the old program and preserve the old
mapping and canonical state. Materialization, CAS and CLOEXEC-stage refusals
continue into a successful retry.

The existing file-exec admission already validates the new entry and stack
before publication. The return adapter uses the caller-owned supervisor
frame and keeps its supervisor stack live through frame construction and
terminal admission. The qualified return operation has the same source,
compiler lock and native text as the previously qualified paths.

## Independent publication and return records

An added observer reads the successful publication before the return
constructor runs. It is enabled only for the file-exec native-return
configuration and only when syscall 59 returns success from the native
publisher. Its output does not influence the loader, constructor or terminal.

| Record | Bytes | Independently checked content |
| --- | ---: | --- |
| X | 9024 | Complete live FD/OFD/inode state and executable pin |
| P | 9024 | Exact native publisher reply, staged metadata, canonical file snapshot and prepared initial stack |
| M | 12288 | All three actual physical pages: code, zero data and initial stack |
| T | 56 | Actual CR3, live PDPT parent, selected shadow directory, physical bank and all three user leaves |
| C | 176 | Complete request to the Core HIA frame constructor |
| R | 160 | Complete native output frame |
| H | 40 | Actual phase, current selectors/flags and supervisor stack |

The host independently advances the existing canonical-state model through
every prior operation, applies CLOEXEC releases, and compares all 9024 live
bytes. It checks the native receipt's generation, inode epoch, entry and
stack against that model. It constructs the initial stack independently,
compares all physical bytes, and checks the actual RX/RW/NX leaf permissions
and live page-directory parent. The original Linux process executes the
identical normal ELF bytes found in the guest's published physical code page.

Each return frame must match the independent full-register model. Every
captured syscall number, argument, preserved register, result, return address,
stack and current supervisor context is checked. The successful-exec frame
must use the exact new entry and stack from the successful publisher receipt.
The old code mapping's real hardware fault remains observed by the original
fixture; that terminal fault observation does not claim a fault-recovery
implementation in the exec path.

## Complete workload and precise controls

The original nine images execute on PC and Q35, retaining the original raw
Linux execution oracle and guest assertions. They cover ordinary exec,
three pre-publication failures with successful retry, the removed old code
mapping, and four existing native VFS publication/admission mutations.

Those existing mutations are also visible directly in the new records:
omitted CLOEXEC publication leaves the old descriptor bytes in the live state;
omitted page-content validation publishes an initial stack with corrupted
argc; omitted text-busy checks produce their exact early publication or
incorrect open result. The return checker explicitly describes each deliberate
mutation instead of counting its wrong result as Linux-equivalent behavior.

Two additional independently compiled HIA constructor controls change only a
successful exec frame. All prior ordinary and failed syscalls retain the
original correct constructor behavior.

| Constructor control | Required hardware result after successful native publication |
| --- | --- |
| Substitute the old 0x602000 stack | CPL3 #PF error 4 at the new entry, with CR2 and user RSP equal to 0x602000 |
| Substitute the old program's return RIP | CPL3 instruction-fetch #PF error 20 at that exact now-unmapped old return address, with the correct new stack retained |

Both controls must first publish the real new mapping and canonical state,
construct the exactly specified bad frame, and execute the native privilege
return. All fifteen GPRs in the actual hardware fault trace must equal the
constructed frame. A generic failure string or timeout is insufficient.
The four PC/Q35 control runs bring the new campaign to 22 guest executions.

Compatibility is checked without inflating that guest-run count. Rebuilding
the nine old-SYSRET file-exec images must reproduce all previously published
ELF and Multiboot hashes. Rebuilding the eleven ordinary native-return
O_TRUNC images must likewise reproduce their published hashes, demonstrating
that the new file-exec-only observer is absent from those configurations.

## Reproduction

```sh
make test-guest-file-exec-native-return \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  HEPTA_USER_FRAME_COMPILER_DIR=/path/to/user-frame-compiler \
  QEMU=/path/to/qemu-system-x86_64
```

The builder also accepts `--native-return-compiler-dir` directly, following
its existing Core and kernel compiler positional arguments. Omitting the new
option retains the legacy return configuration.

The report freezes all source and imported helper identities, both historical
comparison archives, compiler identities, native object text, complete ELF and
Multiboot images, raw observations and exact exception traces. It revalidates
the inputs and generated native artifacts after the entire campaign. The
original Core and kernel compilers must still refuse the full-user-frame
terminal source. The added workflow reproduces all three pinned compilers and
uses the same pinned QEMU package and executable hash; its presence does not
assert that a remote runner has executed it.

## Remaining Linux obligations

The loader retains its bounded static ELF and argument profile, two file names,
eight descriptor/OFD slots, private frame banks and exclusive single-CPU
ownership. This return campaign qualifies the existing first-success and
failed-attempt retry cases. Repeated successful exec is a separate workload.
It does not establish SMP publication, scheduler integration, old-frame
reclamation, arbitrary kernel-fault recovery, signals or the full Linux exec
startup contract. Full Linux acceptance remains HOLD.
