# Native RF-preserving CPL0 IRQ contract

Status: **bounded native contract qualified; full Linux acceptance HOLD**.

The original `kernel-tlb.v1` raw IRQ terminal rejects saved RF. Its retained
external-IRQ refusal is documented in
`validation/privileged-integration-20261203/report.json`. This change adds a
separate, explicitly selected `kernel-rf.v1` profile. It admits RF without
clearing it, captures all fifteen integer registers itself, calls the supplied
dispatcher, validates the returned frame, and executes native `IRETQ`.

The original Core, kernel, and CPL3 user-frame locks are unchanged. Eight
representative original kernel-profile subjects compile to byte-identical ELF
objects with the old and new compilers. Saved DF, TF, IOPL, NT, VM and other
excluded bits remain rejected under this CPL0 contract.

## Compiler and target interface

The separate lock is `compatibility/hia-kernel-rf-toolchain-lock.json`.

| Item | Qualified identity or requirement |
| --- | --- |
| Pinned Hepta commit | `565ee9bb13c06e6aaf748611747617379b76c4c2` |
| Native compiler SHA256 | `79002b59b2fc6ad16a2a3a450935f9b3e70c1648df6549a88c391bca3cbf50cd` |
| Core compiler source SHA256 | `8c96cc4a95028f59ea94728f10eba975a9303babf858be43233a831f3519a777` |
| Source shape | 145 functions, 1,963 blocks, 10,366 operations |
| Bootstrap | Three native generations and two empty-PATH native rebuilds |
| New profile | `hepta.hia.program.kernel-rf.v1` |
| New terminal | `x86.irq.dispatch_kernel_rf()` |
| Effects | Exactly `privilege,read,write,trap` |
| Source form | One exported function, zero parameters/results, one block, terminal followed by `trap user` |

`tools/hia_kernel_rf_overlay.py` authors ordinary Core HIA compiler source.
The executing native compiler uses separate opcode, ModRM, displacement and
immediate emitters. The new implementation does not import an assembled object,
patch a compiler binary, or insert a pre-encoded terminal byte blob. An
independent GNU assembler mnemonic specification checks the ordered decoded
instructions, including each conditional jump over its `UD2` guard.

`src/x86_native_kernel_rf_irq.hepta` exports a direct entry address. The IDT or
an explicitly synthetic contract fixture enters that address without a SysV
call wrapper. A live, exclusive, mapped supervisor capture stack must already
exist. The CPU's five no-error-code frame words occupy the top of that stack.
The entry pushes the fifteen original GPRs before modifying them and clears
the active direction flag before invoking a SysV callback.

`GS_BASE` supplies a nonzero, eight-byte-aligned lower-half descriptor containing
the callback address at offset zero. The callback receives the original frame
in RDI and returns the selected frame in RAX. It must return with IF clear and
the qualified supervisor selectors still active. The terminal can restore the
original frame or a distinct complete frame.

## Frame checks and commit

The 160-byte integer frame has this layout:

| Byte offset | Value |
| --- | --- |
| 0–112 | `r15,r14,r13,r12,r11,r10,r9,r8,rbp,rdi,rsi,rdx,rcx,rbx,rax`, in eight-byte slots |
| 120 | RIP |
| 128 | CS |
| 136 | RFLAGS |
| 144 | RSP |
| 152 | SS |

The pre-dispatch and post-dispatch checks require a nonzero, sixteen-byte-aligned
frame with all 160 bytes below `2^47`; current CS `0x18`, SS `0x10` and IF clear;
full-width saved CS `0x18` and SS `0x10`; nonzero lower-half RIP and RSP; and
sixteen-byte saved RSP alignment. Saved RFLAGS may contain only `0x10AD7`, and
reserved bit one must be set. Saved IF may be clear. RF is admitted unchanged.
Descriptor and callback geometry are checked before their respective accesses.

There are 37 explicit guard sites, followed by a terminal sentinel. The commit
sets RSP to the selected frame, restores all fifteen GPRs and executes `IRETQ`.
No native instruction writes an already captured frame or the selected frame.
The initial push sequence necessarily writes the designated capture stack.

The geometry checks run **after** the raw entry has pushed the original GPRs.
They do not make an initially invalid, unmapped, noncanonical or nonexclusive
capture stack safe. That is a caller ownership/mapping obligation. In the
qualified contract campaign, the three initial geometry guards for a null,
noncanonical or overrun capture pointer are not claimed as individually reached:
invalid stack memory can fault during capture before those guards. All analogous
post-dispatch frame checks are exercised before a returned frame is read.

## Retained CPU qualification

`validation/native-kernel-rf-irq-20261205/checkpoint.json` binds the reports,
original native compiler outputs, exact guest images and raw observations.

| Campaign | Observed result |
| --- | --- |
| Contract guest runs | 344 PC/Q35 runs: 18 positive, 324 exact guard refusals, 2 missing-RF execution-breakpoint controls |
| Exercised distinct guards | 34 of 37; the three initial stack-geometry limitations are listed explicitly |
| Native compiler-source controls | Eight independently compiled incorrect compilers, 16 PC/Q35 detections |
| Native syntax/effect refusals | 46 malformed/new-profile misuse cases |
| Old compiler compatibility boundary | The locked old kernel compiler refuses the new profile |
| Old-profile preservation | Eight subject ELF objects remain byte-identical |

The contract fixture deliberately constructs the five hardware-frame words.
It qualifies the entry/dispatcher/return contract and does not count as external
device interrupt delivery. On every admitted case the independent callback sees
all original GPR canaries. The separate post-return exception capture and QEMU
CPU trace agree on all GPRs, actual RIP, selectors, flags and RSP. Both borrowed
frame buffers remain byte-identical to their independent snapshots.

The RF witness installs an actual execution breakpoint at the first resumed
instruction. RF-preserving `IRETQ` suppresses it once, the instruction executes,
and a following intentional `UD2` is observed. Removing RF from the supplied
frame instead produces a real `#DB` at that first instruction. A separate native
compiler-source control clears RF after validation and is also detected by the
actual breakpoint and the changed original frame.

The other compiler-source controls delete `IRETQ`, swap captured GPRs, swap
restored GPRs, reject RF, admit an excluded IOPL bit, omit the caller-IF check,
and admit the wrong caller CS. Each is compiled twice by the unmodified locked
RF compiler with an empty PATH. No subject or compiler machine code is patched.
Each failure must match its specific CPU/receipt condition; a timeout or an
unrelated fault does not count as detection.

The deleted-IRET control reaches its exact native sentinel with the GPRs already
popped and RSP still pointing into the synthetic input frame. The CPU and fault
observer then use that consumed stack. Its overwritten input bytes are recorded
as part of that deliberate failure, not presented as an immutable positive case.

## Reproduction

With a clean checkout of the pinned Hepta commit and the existing kernel compiler
reproduced into `build/base-kernel-compiler`:

```sh
python3 -B tools/bootstrap_hia_kernel_rf.py \
  --root .upstream/hepta-kernel \
  --base-compiler-dir build/base-kernel-compiler \
  --output build/kernel-rf-compiler

make test-x86-kernel-rf-irq PYTHON=python3 \
  QEMU=/usr/bin/qemu-system-x86_64 \
  HEPTA_KERNEL_RF_COMPILER_DIR=build/kernel-rf-compiler \
  HEPTA_KERNEL_RF_UPSTREAM_ROOT=.upstream/hepta-kernel \
  NATIVE_KERNEL_RF_OUTPUT=build/kernel-rf-guest
```

The workflow locks the tested QEMU 10.0.13 executable hash and exact Debian QEMU
and firmware package versions. It also saves the executed environment receipt.
Its container tag and other packages remain mutable; this is not a claim that
the complete CI environment is bit-identical. Local retained results and hosted
CI execution remain separate evidence.

This contract does not establish general descriptor/frame authority, arbitrary
stack mappings, NMI or nested-fault recovery, CPL3 capture, FPU/SIMD state, FS/GS
switching, general interrupt routing, arbitrary SMP scheduling, or complete
Linux process semantics. Actual device IRQ adoption is a separate integration
campaign. The original profile remains available with its original narrower
contract.
