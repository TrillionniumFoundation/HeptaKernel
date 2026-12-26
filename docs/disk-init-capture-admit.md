# Capture the BSP stack pointer and admit memory in HIA

The optional `--capture-compiler` combines stack capture and admission.
The previous observer configuration called HIA twice between descriptor
activation and phase 2. The new assembly passes the loader windows and
a mutable startup extent to one disjoint HIA entry. The extent is
computed from the live RSP by subtracting the address of `boot_request`
and the 65,536-byte boot stack reservation.

The linked caller must use `boot_request` at 0x400050. The new entry checks
the low window size of 1 MiB and the startup extent of 184,240 bytes
before accessing memory. The exact extent implies RSP 0x43d000. HIA
reconstructs the captured pointer and records it at startup offset 264,
then calls the existing admission provider with all three original views.
A malformed shape returns −22 without memory access. The assembly keeps
the full-width admission status guard before allocation or device access.

## Reproduction

Use the qualified tools from [compiler rebuild](disk-init-compiler-rebuild.md)
and the variables in [anonymous memory and the first stack](disk-init-anon-stack.md).
The capture option can also be selected with just the core compiler for
an independent image build.

```sh
DISJOINT=build/qualified/qualified-tools/disjoint/compiler-rebuilt-2
python3 -I -S -B tests/test_disk_init_capture_admit.py \
  --capture-compiler "$DISJOINT" --core-compiler "$CORE"
python3 -I -S -B tools/build_disk_init_boot_observe.py \
  --compiler "$KERNEL" --descriptor-compiler "$BOOTCALL" \
  --resource-compiler "$BOOTCALL" --core-compiler "$CORE" \
  --resource-phase --timer-compiler "$TIMER" --snapshot-compiler "$KERNEL" \
  --anon-compiler "$ANON" --capture-compiler "$DISJOINT" --output build/capture
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/capture --output build/capture-guests --qemu "$QEMU" --resource-refusals
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/capture --output build/capture-guests --qemu "$QEMU" --resource-refusals --replay
python3 -I -S -B tests/test_disk_init_boot_observe_controls.py \
  --build build/capture --output build/capture-guests
```

## Evidence and limits

The core compiler admits six native objects with 11 records and five
relocations. The host test compares the actual coordinator against an
independent RSP stamp and the original admission provider over guarded
views. It covers 12 successes, 37 refusals, 10 malformed shapes and 128
one-bit length changes with inaccessible roots.

With the original frame, the image above contains 109 native objects,
142 external native calls and 22 direct assembly calls. The capture path
needs 14,352 bytes including the return address. The boot peak remains
20,272 bytes and the required budget stays at 64,912 of 65,536 bytes.
The PC and Q35 suite checks 218 calls across 14 fresh boots and offline
replay. Both the inner and outer full-width statuses are observed, including
the early low-memory refusal. The 142 negative controls exercise caller
bytes, root addresses, provider arguments and returns. Default boot and
full Linux acceptance are unchanged.
