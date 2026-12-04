# Native startup configuration for actual SYSCALL

`src/x86_syscall_setup.hepta` uses the separately locked kernel profile to
execute the actual STAR, FMASK, LSTAR and EFER writes in the existing owned
SYSCALL guest. The selected images replace those four assembly setup writes.
User code subsequently executes the existing real SYSCALL/SYSRETQ path.
The compiler lock, ordinary Core profile and earlier RFLAGS contracts remain
unchanged. Full Linux acceptance remains HOLD.

## Native contract

The exported SysV function is:

```text
f0(gdt, target, expected_star, expected_fmask, expected_lstar, expected_efer)
    -> u64 status
```

The six arguments are `u64`. Its typed effects are `privilege,read,trap`.
The caller owns one CPU's startup state, its mapped 72-byte GDT and its code
for the complete operation. The numeric checks below do not establish that
ownership or make an arbitrary caller-supplied pointer safe.

The native function first reads live RFLAGS and rejects IF=1. It requires an
8-byte aligned GDT address in `[0x100000, 0x400000 - 72]` and a target in the
provisioned kernel alias `[0xffff800000100000, 0xffff800000400000)`. The
assembly observer separately checks the actual GDTR limit and base, live
kernel CS/SS, the supervisor-only PML4 alias and the exact target label.

HIA reads the actual descriptors for kernel CS `0x08`, kernel SS `0x10`,
SYSRET SS `0x3b` and SYSRET64 CS `0x43`. Each descriptor must match the
fixture's complete expected word, apart from the hardware-maintained accessed
bit. It then reads all four MSRs and compares every bit with the supplied old
values. Finally it requires EFER.LME/LMA/NXE set and EFER.SCE clear.

Only after all these checks does the native object write:

| Order | MSR | Written value |
| --- | --- | --- |
| 1 | STAR | `0x0030000800000000` |
| 2 | FMASK | `0x47700` |
| 3 | LSTAR | The admitted owned entry target |
| 4 | EFER | The complete observed old value OR `1` |

SCE is enabled last. The function does not accept arbitrary MSR selectors or
arbitrary selector/FMASK values. No MSR write occurs on an admission refusal.

| Status | Meaning |
| --- | --- |
| `0` | The four writes completed |
| `6` | Invalid GDT/target, descriptor mismatch or unsupported initial EFER mode |
| `9` | At least one complete live MSR differs from the expected old value |
| `16` | Live IF is enabled |

This is a fixed single-BSP startup operation. The caller must exclude
re-entrant or NMI software that changes the table, code or MSRs during the
call. The four WRMSRs are an ordered sequence, not a hardware transaction or
a rollback protocol for an unexpected machine exception. The fixture's
known CPU, supported MSRs, mapping and GDT are explicit prerequisites.

## Independent execution gate

```sh
make test-guest-native-syscall-setup \
  HEPTA_COMPILER=/absolute/path/to/core-compiler/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler \
  QEMU=/absolute/path/to/qemu-system-x86_64
```

The runner compiles each source twice with an empty PATH and requires identical
native output with no undefined symbols. It verifies the complete native
text in both the final ELF64 and its Multiboot ELF32 image. The setup object
must contain four decoded WRMSR instructions; the separately assembled boot
object may retain only its early 32-bit long-mode EFER write. Nine profile,
effect and width errors must be rejected by the locked compilers.

A successful run requires **88 PC/Q35 observations**:

| Campaign | Observations |
| --- | ---: |
| Existing roundtrip, getpid, ENOSYS, stale MSR, stale/bypassed stack and three return-frame controls | 18 |
| Compiled always-getpid dispatcher rejected by actual user RAX after an ENOSYS request | 2 |
| IF, invalid GDT/target, four malformed descriptors, four stale MSRs and repeated setup | 34 |
| Each of the four actual native WRMSR instructions independently replaced by NOPs | 8 |
| Compiled IF, four old-value, GDT and already-active-mode admission bypasses | 14 |
| Existing 43-call variable I/O and 40-call positional I/O guests, with four retained execution/data controls | 12 |

The observer reads all four MSRs independently after the native call and
compares the entire GDT with its pre-call snapshot. Admission refusals must
preserve every MSR and GDT byte, return the expected status and preserve the
incoming IF state. Their QEMU interrupt traces must show no CPL3 execution.
Repeated setup is refused before a second activation. A successful initial
setup prints the full old/new MSR words before the existing Core admission
and real user execution continue.

For I/O composition, the existing independent image, frame-count, register,
payload and actual CPL3 UD2 observers remain in use. The selected controls
include a changed read offset, corrupted R10, corrupted staged payload and
an omitted callee-preserved register restoration. An exception, timeout or
missing positive marker cannot satisfy a negative-control case.

The report identifies the exact source commit/tree, every source and native
object/image, the decoded write mutations, commands and serial/trace hashes.
Both compiler identities and all input/object identities are checked again
at the end. The GitHub workflow preserves the report, executable artifacts,
serial logs and traces for that exact commit. The pre-existing text-mode
boot observer normalizes line endings in its recorded stdout; the new
observer retains exact serial bytes and hashes.

## Remaining architecture boundary

The initial CPU mode transition, GDT/IDT/TSS transport, high-alias provisioning,
independent RDMSR/GDTR observations, user RSP capture, kernel-stack switch,
SYSRETQ and exception/serial bridges still contain GNU assembly. The native
function adopts actual MSR configuration; it does not authenticate general
kernel ownership, implement arbitrary Linux syscalls or remove those other
bridges. General process execution, SMP/re-entry integration and physical
hardware qualification remain separate work.
