# Initializing disk-init state from HIA

Add `--early-records` to the [early startup](disk-init-early-start.md)
build with `--early-compiler`. The original five-view ABI is unchanged.
Omitting the flag retains the previous object and assembly initializers.
The option also works with the pipeline and bootflow entry points.

```sh
python3 -I -S -B tests/test_disk_init_early_records.py \
  --early-compiler "$EARLYCALL" --admit-compiler "$ADMITCALL" \
  --snapcall-compiler "$SNAPCALL"
```

## State transitions

Before descriptor activation the guest validates all five input extents.
A shape failure returns `-EINVAL` without writes or provider calls. On
success it prepares four records in the writable 184,320-byte startup area.
Descriptor and resource failures leave the records available for diagnostics.

| Record | Offset | Bytes | Initial content |
| --- | ---: | ---: | --- |
| Runtime state | 112 | 256 | HDKINIT1, version 1, zero counters |
| Anonymous memory context | 4096 | 256 | HKVMC001, physical roots, bounds, zero reserved words |
| Paging request | 57344 | 64 | Version 3, kernel bounds, page root and first user page |
| Namespace | 69696 | 96 | Two fixed-width names, alpha and beta |

Both ELF images must start with all 672 destination bytes zero. The
link check pins each address used in the HIA code to this memory layout.
The build retains the previous object and checks both object digests and
the unchanged interface. QEMU observes ten additional CPU boundaries in
each run, reads back 39 stable words and verifies the runtime header and
phase-dependent counters separately. Replay checks the same records.

## Verification

The host test exercised 1,336 cases with guard pages on both ends in
separate runs. It compared every byte of the poisoned storage area.
PC and Q35 passed 20 fresh boots for each of two configurations. The
120-object bootflow build passed 904 traced boundaries on replay and
7,653 rejection checks. The pipeline build passed 882 boundaries and
3,967 rejection checks. The earlier boot-records image retained 804
boundaries and passed all 6,874 rejection checks. Bootflow still needs
65,392 bytes including reserves in its 65,536-byte stack. The layout is
fixed and full Linux acceptance remains on hold.
