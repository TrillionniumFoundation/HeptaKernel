# Disk-init boot observations in native HIA

This optional x86-64 profile composes with the frozen 102-object fault-controls
image. It keeps one BSP, fixed writable addresses and the original linker.
`tools/build_disk_init_boot_observe.py` checks the parent source digest, removes
its PHASE macro and replaces five spans. The generated `runtime.S` still owns
ABI transport, branches to the existing fail-stop handler and the original
`native_enter_user` call. No default image or earlier evidence is changed.

## ABI and behavior

The helper is `src/disk_init_boot_observe.hepta`. Its kernel-tlb export f0 is
renamed to `native_disk_init_boot_observe` without changing .text. It expects
four unsigned SysV words in RDI, RSI, RDX, RCX. Only runtime address 0x400070
and length 512 are valid. The event selects the following operation.

| Event | RCX | Access relative to runtime | RAX |
|---|---|---|---|
| 0 | caller RSP, exactly 0x43d000 | save RSP at +232 | 0 |
| 1 | 0 | publish phase 2 at +16 | 0 |
| 2 | 0 | publish phase 11 at +16, increment the u64 count at +104 modulo 2^64 | 0 |
| 3 | 0 | publish phase 14 at +16 after unexpected user-entry return | 1 |
| 4 | 0 | read the full diagnostic at +24 after a nonzero u32 exec status | diagnostic |

Other inputs return −22 before accessing the runtime page. Only events 0–2
may continue after a zero result. Events 3 and 4 jump unconditionally to
the original fatal handler. An exec failure whose diagnostic is zero still
takes that handler. Events use low then high dword transfers, so exclusive
ownership, stable low memory, no concurrent observer and an intact valid
stack are required. There is no atomic 64-bit publication guarantee.
The fixed addresses are checked in both loaded images.

## Reproduction

Run from a complete repository checkout on x86-64 Linux with GNU binutils, a
C compiler and Python 3.11 or later. Use the compiler from the kernel-tlb lock
and the qualified QEMU launcher with its captured runtime dependencies.

```sh
python3 -I -S -B tests/test_disk_init_boot_observe.py --compiler "$COMPILER"
python3 -I -S -B tools/build_disk_init_boot_observe.py \
  --compiler "$COMPILER" --output build/boot-observe
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/boot-observe --qemu "$QEMU" --output build/boot-guests
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/boot-observe --qemu "$QEMU" --output build/boot-guests --replay
python3 -I -S -B tests/test_disk_init_boot_observe_controls.py \
  --build build/boot-observe --output build/boot-guests
```

Use fresh output directories for generation. Replay reads original paths and
performs no launches. The host test maps a fixed page in a separate PIE
without replacing any existing mapping. It checks every byte after 1,560
valid calls and makes the page inaccessible for 980 invalid calls. The
diagnostic read uses a read-only page.

The builder reads 102 native objects from the repository's pinned archive.
It resolves external call relocations against both loaded images and runs
the existing boot, fault, syscall and callback stack analyzers. To replace
only object 026, pass `--frame-bridge FILE --frame-sha256 EXPECTED_SHA256`
with an independently compiled object and its expected identity. Including
`--compiler` adds the boot observer. Omitting it retains the parent caller
for the 102-object frame-only build. External frame objects still need
their own source validation, ABI checks and behavioral tests.

## Observations and limits

For the original bridge the 103-object build had 31 assembly calls and 130
external native calls. Including the return address, the observer needs
2,224 bytes. The boot path still peaks at 20,272 bytes, requiring 64,912
of 65,536 under the existing policy. Fault requires 16,048 of 16,384 bytes.
Syscall and callback require 172,672 of 262,144 bytes.

On PC and Q35 the complete guest runs a user exit(42), a user UD2 fault,
a malformed ELF magic and a rejected ET_DYN layout. Each boot checks three
native entries and returns, captures terminal state over QMP and compares
the read-only disk. Saved replay checks raw QMP messages, command arguments,
stopped observations and filtered CPU traces. Negative controls change 15
transport bytes separately and exercise seven trace or case mismatches.
The unexpected-return event is covered on the host only. The existing user
entry terminates the boot stack at the architectural handoff.

This is a relink of retained inputs. It does not rebuild or independently
requalify the predecessor toolchains. Default adoption, concurrent execution,
general Linux compatibility and full HIA replacement remain open.
