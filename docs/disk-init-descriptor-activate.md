# Construct and activate the boot descriptor tables in one HIA entry

The optional `--descriptor-compiler` argument selects
`native_disk_init_descriptor_activate`. The assembly caller passes three
bounded views and checks one full-width result before the RSP capture.
The original descriptor constructor keeps its original three arguments.
Only success permits IDT activation. Only successful IDT activation permits
TSS activation with selector 0x20.

| View | Size | Use |
|---|---:|---|
| Read-only request | 2,136 | Original 2,128 bytes followed by the linked IDTR address |
| IDT, TSS and receipts at 0x425000 | 4,248 | Original 4,216 bytes followed by the activation receipt |
| GDT at 0x400000 | 72 | Original writable table |

The new receipt uses the first 32 bytes of alignment padding after the
table constructor's receipt. The previous activation slot at 0x4c14d0
remains reserved and must stay zero. The two added physical roots describe
only the pointer and receipt. The views exclude page tables, active stacks
and DMA storage. The IDT, TSS, GDT and existing writable symbols retain
their addresses. The caller checks all three lengths before reading the
request or introducing any loans. It releases the table and request loans
before reading the IDTR address.

## Reproduction

Use the compiler variables and qualified launcher from
[Timer-call handoff](disk-init-timer-handoff.md). The descriptor entry
uses the same Boot-call compiler as resource startup. Each option can be
selected independently.

```sh
python3 -I -S -B tests/test_disk_init_descriptor_activate.py \
  --descriptor-compiler "$BOOTCALL"
python3 -I -S -B tools/build_disk_init_boot_observe.py \
  --compiler "$KERNEL" --descriptor-compiler "$BOOTCALL" \
  --resource-compiler "$BOOTCALL" --core-compiler "$CORE" \
  --resource-phase --timer-compiler "$TIMER" --output build/descriptor
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/descriptor --output build/descriptor-guests --qemu "$QEMU" \
  --resource-refusals
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/descriptor --output build/descriptor-guests --qemu "$QEMU" \
  --resource-refusals --replay
python3 -I -S -B tests/test_disk_init_boot_observe_controls.py \
  --build build/descriptor --output build/descriptor-guests
```

## Verification scope

The builder reproduces archived activation object 092 and incorporates
its unchanged body privately in the new entry. The descriptor call targets
ordinary object 094, which continues to use provider 051. The new entry
also calls the original IDT and TSS terminals in objects 037 and 038.
The full Boot-call metadata for the options above contains 18 records and
13 external calls. The build checks both linked image encodings, all four
stack proofs, the IDTR pointer, receipt placement, exact register setup,
call and fatal branch. With the original frame there are 106 native objects,
139 external native calls and 25 direct assembly calls. The descriptor path
uses 6,800 bytes. Boot stack policy still requires 64,912 of 65,536 bytes.

The 145 guarded host cases run the original table construction using
recorders for just the two privileged activation terminals. They compare
each gate, TSS field, GDT byte and receipt, exercise u64 rollover, and
check malformed views, table refusals and both terminal failures. The
12-guest PC and Q35 corpus adds live checks of the GDT, IDT and TR changes
on every boot. Stopped QMP reads must show one successful invocation of
each step and an untouched former slot. The campaign checks 148 native
calls and 87 negative controls. These results are specific to the pinned
boot environment. The default image and full Linux acceptance gates stay
unchanged.
