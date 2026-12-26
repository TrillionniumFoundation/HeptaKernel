# Construct the first user context after the stack in HIA

The optional `--anon-context` extends the Anon-call entry with the
original context provider at object 083. It calls that provider only
after both anonymous-memory initialization and stack construction return
zero. The early 69,584-byte view and 4 KiB stack page keep their existing
locations. The late view starts at `user_context` and spans 1,680 bytes.
The startup subview begins 464 bytes into that view.

The original 80-byte request stays in read-only storage. After loader
aliases retire, the x86 transport copies its ten words into the alignment
gap between `exec_fetch_context_end` and `system_context`. The destination
at 0x400270 has a dedicated resident root. The HIA entry borrows those
bytes read-only and lends the first 1,280 bytes of the late view to the
context provider. Both loans end before the shared status returns. This
uses the existing one-BSP boot sequence with interrupts disabled.

## Reproduction

Use the variables from [the tagged stop path](disk-init-stop-outcome.md).
The flag can also be used with the Anon-call compiler alone.

```sh
python3 -I -S -B tests/test_disk_init_anon_context.py --anon-compiler "$ANON"
python3 -I -S -B tools/build_disk_init_boot_observe.py \
  --compiler "$KERNEL" --descriptor-compiler "$BOOTCALL" \
  --resource-compiler "$BOOTCALL" --core-compiler "$CORE" \
  --resource-phase --timer-compiler "$TIMER" --snapshot-compiler "$KERNEL" \
  --anon-compiler "$ANON" --anon-context --capture-compiler "$DISJOINT" \
  --exec-compiler "$DISJOINT" --stop-compiler "$BOOTCALL" --output build/context
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/context --output build/context-guests --qemu "$QEMU" --resource-refusals
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/context --output build/context-guests --qemu "$QEMU" --resource-refusals --replay
python3 -I -S -B tests/test_disk_init_boot_observe_controls.py \
  --build build/context --output build/context-guests
```

## Evidence and limits

The 317 host cases compare guard-protected buffers against explicit
calls to the original initializer, stack and context providers. The VM
terminal uses a recording substitute. Cases exercise busy context,
bad startup and request data, counter wraparound, earlier refusals and
192 single-bit length errors. The previous stack-only tests remain valid.

With the original frame, the image contains 109 native objects, 145
external native calls and 19 direct assembly calls. The expanded path
needs 19,856 bytes. The boot peak remains 20,272 bytes and the four stack
proofs pass. The PC and Q35 campaign checks 310 calls across 16 boots
and offline replay. The stopped guest exposes both copies of the request,
the context receipt, GS descriptor and initial IRET frame. The 248
negative controls include changing every observed context word. This
candidate leaves default boot and full Linux acceptance unchanged.
