# One HIA call from physical allocation through device preparation

The optional `--resource-compiler` profile joins [first allocation and
paging](disk-init-memory-paging.md) with [CR3, PIC and device
preparation](disk-init-device-activate.md). The new
`native_disk_init_boot_resources` entry takes three writable views. The
assembly caller branches to the original fatal path on a nonzero u64
result. Only success reaches the disk snapshot.

| Root | Bytes | Subviews used in order |
|---|---:|---|
| Startup at 0x400050 | 184,240 | Boot work and PMM storage, then the full paging view, then runtime observations at +32 |
| Late observations at 0x4c1460 | 464 | PMM and claim counters at +432, paging receipt at +0, CR3 and PIC observations at +32 |
| Device at 0x5f0000 | 256 | Device context after successful activation |

All three lengths are checked before entering a provider. The boot and PMM
loans end before paging reuses the claim. The receipt loan ends before
activation. The late region between the activation and PMM observations
is untouched. The exact HIA activation body is private to this coordinator.
The interval starts after the live stacks and the startup view ends at
the boot stack. The single BSP must retain exclusive ownership with IF
clear and the original admitted RAM reservation.

## Reproduction

Use the [two compiler rebuild](disk-init-compiler-rebuild.md) instructions.
KERNEL is the kernel-tlb producer, BOOTCALL is the rebuilt contract 6
compiler, CORE is the ordinary core compiler and QEMU is the qualified
launcher. Select the resource compiler and core compiler together. This
option owns the two call sites that the separate memory and activation
options would also replace.

```sh
python3 -I -S -B tests/test_disk_init_boot_resources.py \
  --resource-compiler "$BOOTCALL" --core-compiler "$CORE"
python3 -I -S -B tools/build_disk_init_boot_observe.py \
  --compiler "$KERNEL" --resource-compiler "$BOOTCALL" --core-compiler "$CORE" \
  --output build/boot-resources
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/boot-resources --output build/resource-guests --qemu "$QEMU" \
  --resource-refusals
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/boot-resources --output build/resource-guests --qemu "$QEMU" \
  --resource-refusals --replay
python3 -I -S -B tests/test_disk_init_boot_observe_controls.py \
  --build build/boot-resources --output build/resource-guests
```

## Checks and scope

The ordinary prelink gate admits eight archived providers with 14 records
and six relocations. The structural Boot-call observer binds all 14 records
and ten relocations across the four contributing contract 6 objects in
both ELF images. It separately matches all three ordinary imports against
the admitted contract 1 providers. There is no mixed-profile native
prelink claim.

The observer plus this coordinator uses 104 objects and 28 direct assembly
calls. With the original frame the 135 external native calls include five
new provider calls. The resource path consumes 20,128 bytes including its
return address. The peak stays at 20,272 bytes. Existing policy requires
64,912 of 65,536 boot stack bytes. The builder reruns boot, fault, callback
and syscall stack analysis on the selected image.

The 175 guarded host cases compare every startup, late and device byte.
Only the CR3 and PIC terminals use host recording stubs. Four normal guest
cases on each of PC and Q35 cover exit(42), UD2 and two ELF refusals. The
resource profile uses QEMU instruction counting and requires exactly one
record per expected trace boundary. The optional low-memory cases keep
the same valid init disk and executable, varying only guest RAM.

| Guest RAM | Last completed operation | Required result |
|---|---|---|
| 12,288 KiB | Admission | Phase 1, −12, no PMM call |
| 12,440 KiB | First claim | Phase 2, −12, PMM succeeded, no paging call |

Both low-memory paths must preserve zero paging and activation receipts,
skip device publication and stop without user entry. Replay checks saved
CPU traces, full-width returns and stopped QMP observations. The 12-boot
suite observes 86 native calls and includes 47 negative controls. The result
is specific to the pinned machine and firmware. It does not establish
support for arbitrary boards, concurrent boot or full Linux compatibility.

## Optional phase publication

Add `--resource-phase` to the host test and build commands above to publish
phase 2 inside `native_disk_init_boot_resources`. The guest suite discovers
the option from the linked image and build receipt. The predecessor
resource profile stays unchanged when omitted.

After checking the three lengths, the new HIA block writes the full phase
word at startup +48, immediately before any PMM operation. It uses the
existing byte-wise writer from the private activation body. The builder
checks that the only instructions between memory admission return and
resource argument setup are the test and original fatal branch. The
separate phase-2 machine call is absent. With the observer this reduces
direct assembly calls to 27. Resource stack use rises to 20,176 bytes,
still below the 20,272-byte boot peak.

The host initializes nonzero upper phase bytes and compares all storage
on each of 175 paths. The guest trace now includes memory admission in
every case. The 12-boot campaign checks 84 calls and 47 negative controls.
The low-claim refusal must retain phase 2 and the low-admission refusal
must stay at phase 1. The exact same checks apply with the optional
per-task and directory providers.
