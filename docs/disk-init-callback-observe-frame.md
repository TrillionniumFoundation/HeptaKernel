# Observe the captured frame inside HIA

Add `--frame-observe` to a [frame-call build](disk-init-callback-frame.md).
It uses the same compiler and an additional ordinary import of archived
provider 089. The builder keyword is `frame_observe=True`. Without this
switch the direct observer and previous frame caller stay available.

```sh
python3 -I -S -B tests/test_disk_init_callback_frame.py --frame-observe \
  --framecall-compiler "$FRAMECALL" --callback-compiler "$DISJOINT" --core-compiler "$CORE"
python3 -I -S -B tools/build_disk_init_boot_observe.py --output build/observed \
  --compiler "$KERNEL_TLB" --frame-observe --framecall-compiler "$FRAMECALL" \
  --callback-compiler "$DISJOINT" --core-compiler "$CORE"
```

The assembly callback copies RDI and the aligned RSP to two words at
runtime offsets 720 and 728. It passes the live frame directly. The HIA
owner verifies these scalars, the three incoming lengths and the ordered
observer, bridge and callback exit imports. The observer receives the
first 512 runtime bytes and a separate eight-byte slot at offset 736.
The original callback count and phase are published before user copy.
An observer refusal returns immediately. The reserved exit action 16 is
translated to EPROTO if an observer incorrectly returns it.

The new words use existing data padding after the 107-byte import request.
The archived BSS slot stays reserved. The epilogue reloads the new
recovery slot only after a full-width zero action. Both loaded ELFs
bind the zero-filled slots, the scalar stores and the reload. CPU traces
check the observer arguments and result, and stopped QMP snapshots
check all three words on successful and refused boots.

The combined image has 114 native objects, 155 external calls and 11
assembly calls. The syscall and callback stack bounds are 57,904 bytes
each, requiring 177,808 bytes under the existing 262,144-byte allocation.
Boot and fault bounds stay at 20,176 and 4,000 bytes.

The host suite passed 480 checks including five forced observer refusals.
An initial Q35 bad-magic trace contained a repeated translation block and
failed the strict count. A fresh PC and Q35 run passed 20 boots, 532-call
replay and 897 negative checks without filtering duplicate records.
The previous frame profile passed its 475 host checks, 526-call replay
and controls. This qualifies the single-process test path only.
