# CR3, PIC and device preparation in HIA

The optional disk-init activation caller moves one more decision out of
the x86-64 bootstrap. After user page publication the machine supplies
three mutable views to `native_disk_init_device_activate`. HIA now decides
whether the fixed device context may be initialized. The snapshot still
runs only after a successful return.

## Contract

Boot-call contract 6 permits the existing CR3 reload and PIC mask terminals
with their original scalar signatures and privilege effects. The builder
keeps the complete, digest-checked body of `src/disk_init_paging_activate.hepta`
as a private function in the new object. The public function and ordinary
import come from `src/disk_init_device_activate.inc.hepta`. The old object
093 stays in the pinned inventory. The boot stack graph must show that
its public entry is unreachable. The new caller imports the original
ordinary device provider at index 095 with contract 1, two mutable views
and no privilege effect.

| Root | Size in bytes | Purpose |
|---|---:|---|
| 0x4c1480 | 32 | CR3 and PIC invocation counts and full statuses |
| 0x400070 | 512 | Runtime observations |
| 0x5f0000 | 256 | External device control RAM |

A wrong length returns −22 before any terminal or buffer access. Both
expected and candidate PML4 addresses are fixed at 0x41f000, with a 32-bit
physical address limit. A failed reload skips masking and preparation.
A failed mask skips preparation. Only success clears device RAM, marks it
admitted, publishes phase 3 and increments the snapshot count modulo 2^64.
The first failing status is propagated without truncation. The builder
checks the actual pointers, machine code and call targets in both loaded
images. The original single BSP, disabled interrupts, admitted external
reservation and exclusive fixed-address views remain necessary.

## Reproduction

Use the [observer](disk-init-boot-observe.md) and
[memory/paging](disk-init-memory-paging.md) prerequisites. BOOTCALL must
match the compiler in `compatibility/hia-bootcall/toolchain-lock.json`.

```sh
python3 -I -S -B tests/test_disk_init_device_activate.py --activation-compiler "$BOOTCALL"
python3 -I -S -B tools/build_disk_init_boot_observe.py \
  --compiler "$COMPILER" --memory-compiler "$DISJOINT" --core-compiler "$CORE" \
  --activation-compiler "$BOOTCALL" --output build/activation
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/activation --qemu "$QEMU" --output build/activation-guests
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/activation --qemu "$QEMU" --output build/activation-guests --replay
python3 -I -S -B tests/test_disk_init_boot_observe_controls.py \
  --build build/activation --output build/activation-guests
```

The host suite substitutes recording stubs only for the two privileged
terminals. It checks guards, complete buffers, ordering and full-width
results across 80 reload failures, 16 mask failures, four successes and
15 invalid shapes. Actual CR3 and PIC instructions run in the guest.

With the original frame bridge this builds 105 native objects, 29 direct
assembly calls and 135 external native calls. The four Boot-call objects
contribute 12 metadata records and eight relocations. The builder checks
the complete ordered metadata and relocated callers in both ELF images.
The new call consumes 3,656 stack bytes including the return address.
The boot peak stays at 20,272 bytes and requires 64,912 of 65,536 under
the existing policy. All four stack proofs are rerun.

The eight PC/Q35 boots exercise exit(42), UD2, malformed magic and ET_DYN
refusal. Each requires ten native calls in order, including the new export,
both privilege terminals and device preparation. The trace checks arguments,
CR3, CPL, stack pointers and results. Replay checks the additional stopped
QMP read of all four activation words. There are 36 negative controls on
the 105-object profile. Mixed-profile native linker admission, new physical
ownership proofs, default adoption and general Linux parity remain open.
