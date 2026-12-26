# Combined startup and image preparation

The optional pipeline joins [early startup](disk-init-early-start.md) and
[image preparation](disk-init-image-prepare.md) under one HIA entry.
Enable it with `--pipeline-compiler` on a build already using
`--early-compiler`, `--image-compiler` and
[`--compact12-compiler`](disk-init-compact12-providers.md). The existing
transports remain available with the option omitted.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL_TLB" --output build/pipeline-tools \
  --with-pipeline --with-earlycall --with-imagecall
pipeline=build/pipeline-tools/pipeline/compiler-rebuilt-2
python3 -I -S -B tests/test_disk_init_pipeline.py \
  --pipeline-compiler "$pipeline" \
  --early-compiler build/pipeline-tools/earlycall/compiler-rebuilt-2 \
  --image-compiler build/pipeline-tools/imagecall/compiler-rebuilt-2
```

## ABI and control flow

Contract 20 uses `.hia.zabi` and magic `HIAPIW01`. The first three
views use the usual six SysV registers. They carry the read-only low and
high regions and the writable storage below the boot stack. Four more
views occupy eight stacked words. They supply the late startup state,
device context, disk buffer and user pages. The original stack pointer
is captured before stacking any arguments.

The pipeline checks exact extents before borrowing the paging journal
from the late state. It releases the journal after startup and returns
any nonzero status without attempting image preparation. Only a successful
snapshot permits a read-only loan of the disk buffer. A mutable loan
at storage offset 112 supplies the 83,120-byte exec region. The coordinator
returns the complete image result to a single assembly error guard.

Only the two specified imports may pass stacked arguments. The compiler
pushes count then pointer in reverse argument order and immediately
releases 32 bytes for early startup or 16 bytes for image preparation.
Private edges allow seven inputs and one scalar result. The checker
reconstructs the complete relocated body, verifies both edge sequences
and requires every load, push, call and cleanup on the decoded graph.
The existing stack proof checks the 696- and 680-byte local caller depths
and rejects jumps into an argument sequence.

## Verification

A 14-profile compiler rebuild completed 98 native executions and passed
offline verification. Host probes exercised both real HIA coordinators
with four terminal stubs. All 5,672 checks passed including 198 compiler
rejections, malformed extents, early refusals and full-width image errors.

The 120-object profile has 167 external native calls and five direct
assembly calls. The boot peak is 20,464 bytes. The existing reserve rule
requires 65,488 of the configured 65,536 bytes. Fault, syscall and
callback bounds remain 4,000, 57,904 and 57,904 bytes. PC and Q35 passed
20 fresh boots, 748 replayed calls and 3,107 negative controls. The
previous 708-call profile also passed replay and controls. Full Linux
acceptance remains on hold.
