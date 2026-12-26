# HIA generation of boot records and interrupt vectors

Enable `--boot-records` alongside [initialized page tables](disk-init-boot-tables.md).
A first link uses blank, fixed-size record ranges. It provides 273 symbol
addresses and never boots. A pinned HIA object checks the fixed layout,
the executable address ranges and the ordering of all 256 trap stubs before
writing any record. The final link must retain all input addresses.

```sh
python3 -I -S -B tests/test_disk_init_boot_records.py --bootstrap-compiler "$DISJOINT"
python3 -I -S -B tools/build_disk_init_boot_observe.py \
  --bootstrap-compiler "$DISJOINT" --boot-records --output build/records
```

## Generated records

The 2,352-byte buffer contains the Multiboot header and checksum, nine
bootstrap GDT entries, GDTR and IDTR operands, descriptor request,
trap pointer table, optional IDTR address, user-context request and
initial boot request. The direct IRQ handler occupies vector 32. HIA
checks the corresponding trap stub even though that one pointer is
replaced. The optional IDTR address is included in the loaded image
only when selected by the descriptor profile.

The generated code runs at build time and is excluded from the guest.
Both ELF images are checked against an independent encoding. QEMU reads
back the Multiboot header and all 256 vector slots during the paused
terminal snapshot. Replay requires the same commands and ordered values.

## Verification

Host probes passed 2,986 cases including malformed extents, 1,696 invalid
link inputs and 1,024 vector-order failures. The 102-object and 120-object
builds preserved every byte of both loaded segments against their earlier
page-table profiles. In the integrated build only the symbol and string
table sections changed. The symbol names and their values were identical.
PC and Q35 passed 20 fresh boots, 804 calls on replay and 6,874 rejection
checks. The previous integrated page-table profile passed replay and
controls. Full Linux acceptance remains on hold.
