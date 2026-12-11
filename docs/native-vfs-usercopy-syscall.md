# Native VFS user copy through CPL3 SYSCALL

The positive syscall fixture connects the existing native syscall capture and
return terminal to the published [HIA VFS user-copy
coordinator](native-vfs-usercopy-coordinator.md). User code executes real x86-64
`SYSCALL` instructions at CPL3. The unchanged native entry captures the user
frame, the native coordinator performs read/write admission, copying and
commit, and the unchanged native return restores CPL3 execution.

The final campaign passes **12 PC/Q35 guest executions** across six cases. It
observes **36 native captures and completed CPL3 returns**, **24 coordinator
calls**, and **12 full-width `-ENOSYS` results**. Both user-copy pages remain
mapped throughout every run. There are **zero page faults** and one explicit
software completion interrupt per guest. These results establish the normal
syscall composition seam under the resident, single-BSP contract below.

An explicit assembly callback still marshals the saved-frame view and routes
syscall numbers 0 and 1. The default kernel boot path is unchanged. Generic
process memory ownership, syscall-time fault recovery, a native common router
and full Linux acceptance remain open; full Linux acceptance remains **HOLD**.
The [retained publication
evidence](../validation/native-vfs-usercopy-syscall-20261210/README.md) preserves
the final campaign and its original receipts.

## Executed components and the assembly boundary

[`tests/fixtures/x86_vfs_usercopy_syscall.S`](../tests/fixtures/x86_vfs_usercopy_syscall.S)
provides boot setup, user stimulus, the callback bridge and observation.
[`tests/test_x86_vfs_usercopy_syscall.py`](../tests/test_x86_vfs_usercopy_syscall.py)
compiles and binds the same eight objects used by the published coordinator
graph: six ordinary VFS providers, the privileged coordinator and the raw
copier. It adds five separately qualified native objects:

| Object | Existing source or generator | Role in this fixture |
| --- | --- | --- |
| `native_syscall_capture` | [`x86_native_syscall_dispatch.hepta`](../src/x86_native_syscall_dispatch.hepta) | Direct LSTAR target; capture, stack/GS transition, validated native return |
| `native_syscall_setup` | [`x86_syscall_setup.hepta`](../src/x86_syscall_setup.hepta) | Validate and install the existing syscall MSR contract |
| `native_vfs_syscall_gs` | [`x86_vfs_syscall_gs.hepta`](../src/x86_vfs_syscall_gs.hepta) | Install the trusted GS descriptor and kernel stack |
| `native_vfs_syscall_frame` | [`x86_vfs_syscall_frame.hepta`](../src/x86_vfs_syscall_frame.hepta) | Capture the 128-byte saved view and publish only the result into the original raw frame |
| `native_enter_user` | [`hia_user_frame_overlay.py`](../tools/hia_user_frame_overlay.py) | Initial validated transition into the CPL3 stimulus |

All production sources, compiler profiles and release locks remain unchanged.
The coordinator retains its privileged `.hia.kabi` contract; the raw copier
retains its separately qualified machine contract. The existing ordinary
admission gate still admits only the six ordinary providers and refuses the
two privileged graph objects. The five transition objects are separately
bound; this fixture does not grant them ordinary borrowed-view ABI status.

The callback calls the native frame adapter with operation 0, then routes the
captured full-width syscall number. Number 1 calls
`native_vfs_write_usercopy`; number 0 calls `native_vfs_read_usercopy`. The
unsupported branch produces `-ENOSYS`. Adapter operation 1 publishes that
full 64-bit result into the original raw frame, which is returned to the
native capture terminal.

The callback does not perform VFS admission, copy data, publish a copied
prefix or call commit directly. Those operations remain inside the unchanged
HIA coordinator and its providers. The fixture's only direct call to the raw
copier is the boot-time handler-address query. The fixture object is checked for exactly
three `SYSCALL` sites and for no assembly `SWAPGS`, `IRET` or `SYSRET` terminal.
Boot, callback routing, frame-view marshaling and observation remain explicit
assembly responsibilities.

## Capture, request and return contract

Each raw frame is 160 bytes. Its first 120 bytes contain the 15 captured
general registers, followed by RIP, CS, RFLAGS, RSP and SS. The raw register
order is:

```text
r15 r14 r13 r12 r11 r10 r9 r8 rbp rdi rsi rdx rcx rbx rax
```

The native frame adapter receives exactly the first 128 bytes of the
136-byte resident request as its saved-register view. The coordinator receives
the entire 136-byte request. This keeps the copied-prefix word outside the
adapter's saved view.

| Request offset | Meaning |
| --- | --- |
| 0 | Captured RAX: syscall number |
| 24 | Captured RDI: descriptor |
| 32 | Captured RSI: user address |
| 40 | Captured RDX: original count |
| 104 | Captured RCX: post-SYSCALL user RIP |
| 112 | Captured R11: user RFLAGS |
| 120 | Captured user RSP |
| 128 | Coordinator-owned copied-prefix word |

Before each call, the callback resets only the copied-prefix word to
`0x5a5a5a5a5a5a5a5a`. Adapter operation 0 replaces all 128 saved-register
bytes with the actual capture. Positive admission allows the coordinator to
publish the completed prefix. Zero admission and the unsupported route retain
the sentinel. The original requested count remains unchanged.

The two coordinator functions retain the same borrowed-view interface:

```text
(request:mutbuf, stage:mutbuf, state:mutbuf) -> u64
effects(privilege,read,write,trap)
```

Request pointer/length use RDI/RSI, stage pointer/length RDX/RCX, and state
pointer/length R8/R9. The extents are exactly 136, 4,096 and 9,024 bytes. The
result is the complete RAX value, including all bits of a negative errno.

The driver compares every byte of the original and returned raw frames. Only
the saved RAX word at raw-frame offset 112 may change. User code records all
15 returned general registers, RSP, RFLAGS, CS, SS and GS before using scratch
registers for later observation. RCX and R11 are compared with the values
defined by `SYSCALL`: the actual linked return RIP and saved user flags.
Pre-SYSCALL RCX/R11 seeds are not treated as preserved registers.

The current campaign uses user RFLAGS `0x202`, CS `0x43`, SS `0x3b`, GS
selector `0x3b`, and user RSP `0x40003000`. It adds no new flag-boundary or
user-DF qualification. The existing native capture and return guards remain
in force.

## Resident memory, stack and GS

| Region | Virtual address or size | Fixture role |
| --- | --- | --- |
| Copy window | `[0x600000,0x602000)` | Two resident 4 KiB US/RW/NX pages |
| User code | `0x40000000` | Separate US/read-only/executable page |
| User observations | `0x40001000` | Separate US/RW/NX page |
| User stack | `[0x40002000,0x40003000)` | Separate US/RW/NX page |
| Syscall stack | 262,144 bytes | Exclusive, resident callback and nested native frames |
| Boot and observer stacks | 16,384 bytes each | Separate resident stacks |
| GS descriptor | 16 bytes, aligned to 16 | Outside the complete syscall stack |

The user-copy backing pages are physically disjoint from the resident request,
stage, VFS state, stacks, tables, code and observation resources. Supervisor
aliases of those same two backing pages exist for fixture observation.
Numerical user addresses alone do not establish ownership or physical
nonaliasing. The complete serialized roots, all declared resident extents and
executable extents are checked against the linked image layout.

Execution uses one BSP, four-level paging, CR0.WP set and SMAP, LA57 and
FSGSBASE clear. Kernel calls require IF0 and DF0, exclusive resident roots,
stable mappings and no live red-zone data. Scheduling, nested syscalls,
concurrent IRQ/NMI work and mapping changes are outside this contract. The
262,144-byte stack is the qualified fixture configuration; it is not a general
kernel stack bound.

The unchanged setup installs STAR `0x0030000800000000`, FMASK `0x47700` and
LSTAR at the supervisor high alias of `native_syscall_capture`. The observed
EFER is `0xd01`. During the callback, the active GS base is the descriptor,
KERNEL_GS_BASE is zero, and CS/SS are `0x8`/`0x10`. After each native return,
the descriptor again holds the original kernel stack top. At final CPL3
completion, the active GS base is zero and KERNEL_GS_BASE is the descriptor.

GS selector and hidden base are checked separately. The fixture's user GS
selector is `0x3b` with base zero; these observations do not establish TLS
switching or support for arbitrary user GS bases.

If `top` is the resident syscall-stack top, the raw frame is at `top - 160`
and callback entry RSP is `top - 168`. Saving the six SysV callee-saved
registers and adding one alignment slot puts RSP at `top - 224` before
nested calls. The driver verifies those exact positions, all six callee-save
canaries, the descriptor and GS values before and after the native work, and
complete stack restoration across all three syscalls.

## Positive campaign and observed results

[`tests/usercopy_syscall_support.py`](../tests/usercopy_syscall_support.py)
constructs six deterministic sequences. Each guest starts with two precreated
descriptors referring to the same resident inode through separate open-file
descriptions: FD 0 is write-only, FD 1 is read-only. The sequence writes from
one user range, reads into a distinct destination, and invokes unsupported
number 39. The positive read payload is checked to differ from the prior
destination bytes, so unchanged user memory cannot satisfy the read result.

| Case | Requested count | Initial cursor | Write result | Read result | Unsupported result |
| --- | ---: | ---: | ---: | ---: | ---: |
| `one-byte` | 1 | 0 | 1 | 1 | -38 |
| `unaligned-37` | 37 | 0 | 37 | 37 | -38 |
| `cross-page-32` | 32 | 0 | 32 | 32 | -38 |
| `full-page` | 4,096 | 0 | 4,096 | 4,096 | -38 |
| `short-at-capacity` | 16 | 4,088 | 8 | 8 | -38 |
| `zero-count-mapped` | 0 | 7 | 0 | 0 | -38 |

Every row passes on both PC and Q35 under QEMU TCG with `qemu64`. The
cross-page case crosses a present-page boundary. The short result comes from
the bounded file capacity. Neither result depends on an inaccessible page.
The zero-count case uses mapped addresses and still enters both coordinators.
The unsupported invocation checks error transport and route isolation; it
does not qualify Linux `getpid` semantics.

Expected request, stage, state and user bytes come from the unchanged
independent admission/staging/commit models, cross-checked against the
existing independent VFS operation model. After every syscall, the driver
compares all **21,448 bytes** of those four roots, both complete raw frames,
the callback context and the actual CPL3 return snapshot. It checks both OFD
cursors, inode content and metadata through the complete state comparison.
The unsupported route preserves stage, VFS state and user data.

Counts come from the observed capture, coordinator and unsupported entry
counters, together with the three completed user snapshots per guest. The
report does not claim measured leaf-copy or commit-call counts. The totals
are 12 guests, 36 captures, 36 returns, 24 coordinator calls and 12 unsupported
results.

After the third return, the user stimulus executes DPL3 `INT 0x80` solely to
enter a dedicated completion observer on a separate IST stack. This is not an
IA32 Linux syscall implementation. Exactly one software event is required per
guest; page faults and other exception events are absent. The entire final
observer frame is independently compared with the last expected user frame,
accounting for the stimulus's final RAX selector value and completion RIP. It
is also compared with the emulator's event-register record. The prior
[CPL0 coordinator fault campaign](native-vfs-usercopy-coordinator.md) retains
its separate evidence; its recovered faults are not syscall-time fault credit.

## Object, loader and evidence binding

The driver seals and rechecks the exact six ordinary provider objects, the
coordinator, raw copier and five transition objects used for linking. It
compares complete native text with only declared relocations applied and
retains the coordinator's original privilege metadata. The complete `.text`
and `.user` sections must agree across the ELF64 image and its ELF32 multiboot
conversion. Each executable section must lie wholly inside one file-backed
RX identity `PT_LOAD`, with matching section/segment file offsets. All four
initial serialized roots must agree with their fixture bytes in the RW
identity load segments of both images.

The final run rechecks sources, tools, original and sealed objects, linked
images and serialized inputs before accepting its report. It retains and
rereads **179 source inputs, 17 tool identities and 1,084 artifacts**. An
independent review reread those identities with zero mismatches. Filtered
`--case` or `--board` runs are marked development-only and cannot receive full
campaign credit.

| Final receipt or source | SHA-256 |
| --- | --- |
| Guest `report.json` | `983c3b01446772c4ec368008f1dac5f002e049311cd08f6faf728a363b50d91d` |
| Guest `native-graph/report.json` | `e46548f5e57890e39c40333e9579a38c35256cba92b574fa15015672ba003ca7` |
| Syscall driver | `ded6a654642a82b7963954975799c37a58df0b62e7be22cede8b74824a1193b3` |
| Independent fixture support | `492139a3a0abc213c91ed9fae92ac17964dff03a626a6f7c44b9f24d69140cc9` |

## Reproduce

Start with the qualified core, kernel, views, subviews, user-copy and
kernel-views compiler directories described in the [coordinator
instructions](native-vfs-usercopy-coordinator.md#reproduce), together with
the unchanged [syscall capture](native-syscall-capture.md) and [user-frame
return](native-user-frame-return.md) profiles. The successful final campaign
used these arguments:

```sh
python3 -B tests/test_x86_vfs_usercopy_syscall.py \
  --compiler-dir .toolchain/kernel-views-release1 \
  --usercopy-compiler-dir .toolchain/usercopy-compiler-release2 \
  --capture-compiler-dir .toolchain/syscall-capture-syscall-seam \
  --kernel-compiler-dir .toolchain/kernel-compiler-r2 \
  --user-frame-compiler-dir .toolchain/user-frame-syscall-seam \
  --views-compiler-dir .toolchain/link-views-compiler \
  --subviews-compiler-dir .toolchain/link-subviews-compiler \
  --core-compiler .toolchain/compiler/native-compiler \
  --qemu .toolchain/bin/qemu-system-x86_64 \
  --qemu-binary .toolchain/qemu-root/usr/bin/qemu-system-x86_64 \
  --output build/native-vfs-usercopy-syscall-final1
```

Use a fresh output directory when retaining an earlier run. `--qemu` names
the launcher and `--qemu-binary` names the underlying emulator executable;
they may be the same system executable on another host. The final recorded
emulator is QEMU 10.0.13. The command also runs the focused coordinator graph
builder and retains its `native-graph/report.json`.

The Make target is `test-native-vfs-usercopy-syscall`, with output selected by
`NATIVE_VFS_USERCOPY_SYSCALL_OUTPUT`. Existing compiler variables select the
inputs: `HEPTA_KERNEL_VIEWS_COMPILER_DIR`, `HEPTA_USERCOPY_COMPILER_DIR`,
`HEPTA_SYSCALL_CAPTURE_COMPILER_DIR`, `HEPTA_KERNEL_COMPILER_DIR`,
`HEPTA_USER_FRAME_COMPILER_DIR`, the existing views/subviews variables and
`HEPTA_COMPILER`. The existing QEMU variables remain in use.

## Remaining integration obligations

This fixture qualifies the fully mapped positive syscall path through the
native coordinator. Syscall-time partial copying or recovery from a user
fault has not been executed by this campaign. The fixed two-page window,
exclusive roots, precreated descriptors and single-BSP machine contract do
not establish general process-owned mappings, concurrent unmap, scheduling,
signals, SMP, SMAP, nested entry or arbitrary TLS state.

The assembly callback remains responsible for routing and frame-view
marshaling. A general native privileged linker and native common-router
integration remain separate work. Boot and completion observation retain
assembly, and the normal kernel boot target has not adopted this fixture.
The full-HIA target-purity and complete Linux acceptance gates remain open.
