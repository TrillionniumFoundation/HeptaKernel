# Firmware memory admission with block-local slots

Add `--block-memory` to the [block12](disk-init-block12.md) guest
build with `--capture-compiler`. The five providers are inseparable
and keep their existing public signatures, effects and slot numbers.

| Slot | Action |
| --- | --- |
| 80 | Admit the startup buffers and record the status |
| 45 | Validate the boot map and publish memory receipts |
| 46 | Measure and convert the Multiboot map |
| 47 | Check RAM coverage against the E820 map |
| 48 | Check reserved regions |

The original capture object remains the caller. Prelink admission
checks the six-object group and its five relocations. Each of the
other five inputs is rebuilt in its original profile, compact12 and
block12. The selected code must match every decoded instruction
after the predicted stack layout changes. The verifier also checks
all linked text and provider return sites in both images.

```sh
python3 -I -S -B tests/test_disk_init_block_memory.py \
    --compact12-compiler "$COMPACT/compiler-rebuilt-2" \
    --block12-compiler "$BLOCK/compiler-rebuilt-2"
```

The host suite compares the complete guarded input and output
regions against an independent interval model and a direct provider
call. It checks malformed records, duplicate publication, partial
windows, excluded ranges and full-width length refusals.

Run all PC and Q35 cases with resource refusals, both register
campaigns and the negative controls. The CPU checks distinguish the
seven PC records from the nine Q35 records. In the regular case the
ordered trace adds 66 boundaries. Two map calls precede nine E820
queries and four reservation checks. The low-admission case stops
after the last E820 refusal and omits that reservation check. The
inner status 5 must propagate as ENOMEM to the capture caller.

This profile pins QEMU's instruction clock to shift 4 on both
boards. Lower shifts can interrupt the second map invocation before
the translation block executes. Traces containing duplicate rows
are rejected.

In the 120-provider [block14](disk-init-block14.md) image, maximum
stack below memory admission dropped from 12,984 to 4,584 bytes.
The overall boot maximum dropped from 16,976 to 16,816 and is now
limited by snapshot I/O. Neither the configured reservation nor
the default profile changed.
