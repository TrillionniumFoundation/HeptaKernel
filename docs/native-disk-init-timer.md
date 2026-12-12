# Continuous native IRQ0 service in the default disk-init runtime

The default [disk-init runtime](disk-init-runtime.md) now services real
PIC/PIT IRQ0 events during CPL3 execution of its disk-loaded `/bin/init`.
Native HIA owns timer setup, the direct interrupt entry, complete integer
capture, PIC acknowledgement, PIT rearm and unchanged-frame return. The
runtime has no IRQ quota or observer completion protocol. The timer continues
when the sole user process finishes its workload and remains in a user loop.

This is one BSP and one fixed process, with user GS base zero. It supplies a
continuous interrupt service path, not a scheduler, clock API or general
interrupt controller. Full Linux acceptance remains **HOLD**.

## Native owners and executable binding

The source-bound contract is
[`compatibility/disk-init-timer-abi.json`](../compatibility/disk-init-timer-abi.json).
Three separately compiled objects enter the default image:

| Source | Linked export | Compiler profile | Responsibility |
| --- | --- | --- | --- |
| `src/x86_native_irq_user.hepta` | `native_disk_init_irq_user` | `hepta.hia.program.irq-user.v1` | Direct CPL3 interrupt entry and unchanged-frame return |
| `src/disk_init_timer_start.hepta` | `native_disk_init_timer_start` | `hepta.hia.program.kernel-tlb.v1` | Admit state, configure PIC/PIT and publish initial ownership |
| `src/disk_init_timer_irq.hepta` | `native_disk_init_timer_irq` | `hepta.hia.program.kernel-tlb.v1` | Validate the live service state, acknowledge IRQ0 and rearm |

Only the public ELF symbol name changes from each native `f0`; the native
instruction bodies remain unchanged. The build verifies complete source,
compiler and object identities, then binds all linked native text and both
ELF64 and Multiboot ELF32 load images. It checks the timer-start call count,
actual state/descriptor/stack arguments, return-status guard and executable
IRQ/callback targets. Privileged owners are never executed on the build host.

The retained timer checkpoint contains 53 native objects: 32 in the existing ordinary
graph, eight in the boot graph and thirteen separately bound privileged
objects. It uses eight locked compiler profiles and binds 21 external native
call sites. The two ordinary graphs retain their existing gate32/gate24
admission; this integration does not establish a general mixed-profile gate.
The [current runtime composition](disk-init-runtime.md#build-and-executable-identity)
also includes the later separate PMM graph. Its
[PMM integration evidence](native-disk-init-pmm.md#executed-evidence) qualifies
that distinct 56-object image; the counts below remain bound to the historical
53-object timer checkpoint. The later historical
[single-stack image](native-disk-init-stack-claim.md#executed-evidence) records
2,998 CPL3 IRQs and 71 additional idle IRQs. The historical
[six-page user-memory image](native-disk-init-user-memory-claim.md#executed-evidence)
also has 57 objects but its own execution receipt: 3,072 CPL3 IRQs and
76 additional idle IRQs in ten PMM boots, with all six allocated frames held
across resumed user execution. The current
[58-object retirement image](native-disk-init-loader-alias-retire.md#executed-evidence)
observes 2,949 CPL3 IRQs, including 74 resumed idle IRQs in its own ten-boot PMM
matrix. The five temporary loader aliases stay absent while all six frame
owners and timer state remain valid across resumed user execution. Timer
sources are unchanged. The counts below remain evidence for the
historical timer image.

## Boot order and resident ownership

The [version-2 descriptor constructor](native-disk-init-descriptor-tables.md)
admits a 2,128-byte request containing an 80-byte header and 256 targets.
Vector 32 points directly to `native_disk_init_irq_user`, with selector
`0x18`, interrupt-gate attributes `0x8e` and IST 0. TSS.RSP0 selects the
dedicated IRQ stack when the CPU enters from CPL3. Other vectors retain the
diagnostic assembly trap targets and IST 1 on the separate fault stack.

The [version-2 user-context constructor](native-disk-init-user-context.md)
admits an 80-byte physical request and the original 88-byte startup record.
It publishes a 192-byte context: descriptor32 followed by the initial
raw160 user frame. The shared descriptor has this exact layout:

| Offset | Word |
| --- | --- |
| 0 | Existing SYSCALL callback |
| 8 | Existing SYSCALL stack top/exchange slot |
| 16 | `native_disk_init_timer_irq` |
| 24 | Address of `irq_state` |

The IRQ terminal and callback preserve all four words. The existing SYSCALL
entry retains its balanced use of the first sixteen bytes. IRQ and SYSCALL
each own a separate 262,144-byte resident stack; the fault stack is 16,384
bytes. State256, descriptor32 and the stacks are disjoint. The final-image
binder authenticates the numerical addresses against actual linked objects;
range checks in a native function alone do not establish pointer provenance.

The PMM-backed user stack is separate from both privileged stacks. User RSP
and the IRQ raw-frame contract retain their fixed virtual values. Resumed
guest observations compare the independently predicted physical user-stack
page, allocator metadata and claim while checking the existing separate
SYSCALL/IRQ frames. Timer service does not allocate, free or release the page.

After successful context publication, GS setup and SYSCALL setup, the caller
invokes `native_disk_init_timer_start(irq_state, gs_descriptor, irq_top)`.
Kernel IF and DF are clear. The starter checks geometry, descriptor state and
the complete initially zero 256-byte state before memory or device writes.
It remaps the PIC to vectors 32/40, uses masks `0xfe`/`0xff` so only IRQ0 is
unmasked, and programs one-shot PIT command `0x30` with divisor 11,932.
Hardware programming precedes successful state publication. Native user
entry then restores its admitted RFLAGS `0x202`, enabling delivery at CPL3.

The earlier native PIC mask-all operation remains in the boot sequence before
device-context initialization. Observers therefore distinguish the masked
boot phase from successful timer startup. A later permanent kernel stop
keeps IF clear; it does not reclaim memory or reset the device.

## Continuous service and state layout

Hardware supplies the privilege-return frame on the dedicated stack. The
native terminal captures all fifteen GPRs before using scratch registers,
admits the complete 160-byte frame and switches GS. It invokes the trusted
timer callback with the original frame address and state pointer. The
callback requires the exact raw-frame address `irq_top - 160`, its admitted
descriptor, divisor and state version, zero reserved words, and
`arms = ticks + 1`.

Successful service observes master PIC ISR exactly 1, copies the complete
raw160 into state, issues specific IRQ0 EOI `0x60`, observes ISR 0 and rearms
the one-shot PIT. It increments the full-width tick and arm counters. It
preserves the original raw return frame, descriptor and both GS bases.
The terminal rechecks the original frame and returns through adjacent native
`SWAPGS`/`IRETQ`; the callback cannot nominate a replacement return frame.

`irq_state` is 16-byte aligned and exactly 256 bytes:

| Byte offset | Bytes | Meaning after successful service |
| --- | ---: | --- |
| 0 | 8 | Version 1 |
| 8 | 8 | Completed IRQ ticks |
| 16 | 8 | Last PIC ISR before EOI, exactly 1 |
| 24 | 8 | Last PIC ISR after EOI, exactly 0 |
| 32 | 8 | PIT arms, exactly `ticks + 1` |
| 40 | 8 | Reserved error word, zero |
| 48 | 8 | Bound GS descriptor address |
| 56 | 8 | Expected raw-frame address, `irq_top - 160` |
| 64 | 8 | PIT divisor, 11,932 |
| 72 | 8 | Reserved status word, zero |
| 80 | 8 | Last IA32_KERNEL_GS_BASE observed in the callback, the user GS base zero |
| 88 | 8 | Reserved word, zero |
| 96 | 160 | Complete last raw IRQ frame |

Immediately after startup, ticks are zero, arms is one, the bound addresses
and divisor are published, and diagnostic/frame words remain zero. A separate
16-byte `timer_start_state` records one setup call and its status zero.

The source contract uses status 6 for invalid geometry, 9 for stale state,
10 for a hardware mismatch, 16 for IF/DF admission and 75 for counter
overflow. It refuses before counter wrap. Those branches and their ordering
have received source review; dynamic timer counter-overflow and stale-state
refusal have **not** been exercised. Hardware failure may leave device effects
or partial diagnostics; atomic device rollback is not claimed. There is no
test quota, elapsed-time limit or completion token in the production owner.

## Executed evidence

The compact [2026-12-12 validation receipt](../validation/native-disk-init-timer-20261212.json)
binds the source identities and original reports. The qualified Multiboot
image SHA-256 is
`9ef2924151fd93167f74b8a1b516cc01f0550f4f363b2f517e8ac7bc092be4f8`.
The actual QEMU executable is pinned to
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.

`tests/test_disk_init_timer.py` creates independent user programs and ext2
disks after freezing the runtime and observer inputs. The kernel never sees
their expected results or workload counts. Four PC/Q35 boots execute 308
SYSCALLs and 308 returns, with 1,447 actual CPL3 IRQ0 events:

| Board | ext2 block size | SYSCALL/return pairs | Actual IRQ0 events | IRQs during workload | First → second stopped tick count |
| --- | ---: | ---: | ---: | ---: | --- |
| PC | 1,024 | 66 | 299 | 284 | 291 → 299 |
| PC | 4,096 | 88 | 404 | 390 | 395 → 404 |
| Q35 | 1,024 | 66 | 310 | 295 | 301 → 310 |
| Q35 | 4,096 | 88 | 434 | 419 | 425 → 434 |

The trace contains 1,388 IRQs outside the final user loop, interleaved with
the syscall workload. At both later observation boundaries the CPU is at
CPL3 inside that loop. QMP stops each guest, resumes it and stops it again;
35 additional IRQs occur across those resumed intervals. The same syscall
count, user/VFS state and last syscall frame remain unchanged during that
additional service. QMP reads state and controls execution without writing
guest memory.

The observer checks actual `Servicing hardware INT=0x20` markers, origin
`i=0`, CPL3 and exact agreement between hardware-event and tick counts. At
each boundary it compares the last event's complete GPR/RIP/CS/RSP/SS state
with the raw160 state copy and resident IRQ-stack frame, then checks all
fifteen resumed user GPRs, RSP, flags, user GS selector/base, CR3 and the full
descriptor32. It independently compares the last SYSCALL frame and saved
request. Existing runtime observations still check loader admission, all
page tables and descriptors, the actual loaded ELF, device ownership and
complete VFS/syscall results.

The pinned emulator's saved IRQ frame has RF set. The pre-entry CPU trace,
raw saved frame and later resumed user flags are separate observations. The
oracle checks their exact expected values and does not claim a measurement
of RF at the instant `IRETQ` completes. Eight altered-observation controls per
boot, 32 in total, are rejected: tick count, arm count, reserved state, saved
IRQ GPR, resident IRQ GPR, shared descriptor prefix, last SYSCALL GPR and a
resumed CPU register. These alter copied evidence, not live guest state.

Additional results in the same receipt retain their distinct scopes:

| Campaign | Executed result | Image and qualification scope |
| --- | --- | --- |
| Ordinary disk runtime | 12 boots, 308 SYSCALLs and 308 returns | Same frozen image; four successful programs plus disk/ELF/memory refusals |
| Single-process runtime | 6 boots, 150 SYSCALLs, 144 returns, 54 fstat calls, 4,320 stat bytes compared | Same frozen image; six terminal exits do not return |
| CPL3 stop paths | 4 boots, 4 delivered exceptions, 264 exact debug bytes | Same frozen image; immediate user faults occur after timer setup but before its first tick |
| CR3 refusal | 4 boots and 4 refusals, zero device-initialization calls | Separately bound test-only caller variants; same 53 native objects, before timer startup |
| Descriptor constructor v2 | 5,466 calls, 97 publications and 5,369 refusals | Standalone host constructor; 9 protected-memory calls and 6 compiled controls |
| User-context constructor v2 | 1,241 calls, 281 publications and 960 refusals | Standalone host constructor; 7 protected-memory calls and 6 compiled controls |
| Make/cache readback | Identical ELF32/ELF64 images, 171 identical runtime source identities, no new revision | Eight compiler arguments and repeat reuse checked; zero additional QEMU boots |

Sources, tools, compiler identities, loaded native text, frozen runtime image
and disks are reread after their respective campaigns. The receipt does not
claim that GitHub Actions has executed these results. Historical 44-, 47-,
49- and 50-object receipts remain evidence only for their own images. The
separate [IRQ terminal campaign](native-irq-user.md) qualifies its reusable
component with sixteen fixture boots; those boots are not default-runtime
timer executions.

## Reproduce

Follow [the eight-profile build instructions](build.md#build-the-standalone-disk-init-runtime),
including the IRQ-user compiler release lock. Then use the standard runtime
compiler selections and qualified emulator:

```sh
make test-disk-init-timer \
  HEPTA_IRQ_USER_COMPILER_DIR=.toolchain/irq-user-compiler \
  QEMU=/path/to/qualified/qemu-launcher \
  QEMU_BINARY=/path/to/qualified/qemu-system-x86_64 \
  DISK_INIT_TIMER_TEST_OUTPUT=build/disk-init-timer
```

This target builds or revalidates the default runtime before the separate
guest campaign. To use an already verified runtime report directly:

```sh
python3 -B tests/test_disk_init_timer.py \
  --runtime-report build/disk-init-runtime/report.json \
  --qemu /path/to/qualified/qemu-launcher \
  --qemu-binary /path/to/qualified/qemu-system-x86_64 \
  --output build/disk-init-timer
```

The evidence directory must be fresh, and the existing ext2 fixture tools
must be available. The observer launches and terminates its own QEMU
processes; the kernel retains its ordinary indefinite user-execution policy.

## Remaining boundary

The qualified service assumes resident stable mappings, exclusive ownership
of both stacks, descriptor and state, trusted callback text, one BSP, kernel
IF/DF clear and user GS base zero. No nested IRQ, NMI, concurrent callback,
SMP, FP/SIMD or other extended CPU state is qualified. The fixed process has
no scheduling or general process/virtual-memory lifecycle. Other device IRQs,
accurate timekeeping, real hardware and dynamic timer-state refusal remain
separate obligations. This increment closes the default runtime's continuous
IRQ0 integration gap without promoting any whole-Linux acceptance gate to
complete.
