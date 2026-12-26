# Initialize anonymous memory and construct the first user stack in HIA

The optional `--anon-compiler` joins anonymous-memory initialization and
user stack construction at a single x86 boot call. It takes three mutable
views after the loader alias retires. The early view spans 69,584 bytes at
`runtime_state`, the late view spans 1,216 bytes at `startup`, and the last
view holds the claimed 4 KiB page from `user_memory_work + 128`. The HIA
entry requires exact sizes before borrowing any subviews.

The private initializer gets 65,600 bytes at `system_context` and a 16-byte
receipt. A refusal releases both loans and immediately returns its full
64-bit status. Only success lends the 512-byte runtime, 88-byte startup
record and claimed page to the original stack provider. The assembly
keeps the fatal-status branch before user context construction.

## Reproduce the candidate

Follow [compiler rebuild](disk-init-compiler-rebuild.md) with both
`--with-anon` and `--with-timer`. Use the other variables from
[descriptor activation](disk-init-descriptor-activate.md).

```sh
ANON=build/profiles/anoncall/compiler-rebuilt-2
TIMER=build/profiles/timercall/compiler-rebuilt-2
python3 -I -S -B tests/test_disk_init_anon_stack.py --anon-compiler "$ANON"
python3 -I -S -B tools/build_disk_init_boot_observe.py \
  --compiler "$KERNEL" --descriptor-compiler "$BOOTCALL" \
  --resource-compiler "$BOOTCALL" --core-compiler "$CORE" \
  --resource-phase --timer-compiler "$TIMER" --snapshot-compiler "$KERNEL" \
  --anon-compiler "$ANON" --output build/anon
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/anon --output build/anon-guests --qemu "$QEMU" --resource-refusals
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/anon --output build/anon-guests --qemu "$QEMU" --resource-refusals --replay
python3 -I -S -B tests/test_disk_init_boot_observe_controls.py \
  --build build/anon --output build/anon-guests
```

## Evidence and limits

The build reproduces object 085 with the pinned Anon-call compiler. It
checks the contract 5 call into VM provider 063, the ordinary binding to
082 and the exact metadata in both linked images. The original 085 stays
in the inventory and leaves the reachable boot graph. With the original
frame this configuration has 108 native objects, 141 external native calls
and 23 direct assembly calls. All four stack checks pass. This subtree
uses 19,664 bytes including the return address, below the existing boot
peak of 20,272. The required boot budget remains 64,912 of 65,536 bytes.

The 165 host cases cover 15 malformed shapes, 100 VM refusals, 25 stack
refusals and 25 successes with guarded storage and substitute providers.
The PC and Q35 campaign verifies 218 calls across 14 boots and repeats
the checks offline. On successful initialization, the traces must agree
with the actual physical frame, its user PTE, both receipts, the initial
RSP, argv and the auxiliary vector. Earlier refusals must leave the
receipts clear. The 127 negative controls include changed roots, machine
instructions, register arguments, statuses and the claimed page. This
candidate leaves the default image and full Linux acceptance unchanged.
