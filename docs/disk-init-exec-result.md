# Return full-width executable startup errors from HIA

The optional `--exec-compiler` moves executable refusal handling into the
disjoint HIA caller. The x86 entry supplies the same disk, runtime and
startup views. It tests a single 64-bit return value before page loading.
The prior 32-bit result branch, separate diagnostic observer and refusal
jump leave the selected boot path.

The caller validates all three lengths, fetches the executable into the
65,536-byte window, and ends its mutable loan before ELF preparation.
A failed fetch bypasses the ELF provider. On either refusal the original
helpers write the full-width diagnostic at runtime offset 24. HIA returns
that word. A malformed outer shape or a refusal with a missing diagnostic
returns −22 so that neither can reach the page loader. A success returns
zero regardless of any previous diagnostic.

## Reproduction

Use the variables in [capture and memory admission](disk-init-capture-admit.md).
This entry also supports independent image checks with the disjoint and
core compilers.

```sh
python3 -I -S -B tests/test_disk_init_exec_result.py \
  --exec-compiler "$DISJOINT" --core-compiler "$CORE"
python3 -I -S -B tools/build_disk_init_boot_observe.py \
  --compiler "$KERNEL" --descriptor-compiler "$BOOTCALL" \
  --resource-compiler "$BOOTCALL" --core-compiler "$CORE" \
  --resource-phase --timer-compiler "$TIMER" --snapshot-compiler "$KERNEL" \
  --anon-compiler "$ANON" --capture-compiler "$DISJOINT" \
  --exec-compiler "$DISJOINT" --output build/exec-result
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/exec-result --output build/exec-guests --qemu "$QEMU" --resource-refusals
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/exec-result --output build/exec-guests --qemu "$QEMU" --resource-refusals --replay
python3 -I -S -B tests/test_disk_init_boot_observe_controls.py \
  --build build/exec-result --output build/exec-guests
```

## Evidence and limits

The builder reproduces the prior coordinator at object 081. The new
caller and original fetch, parser, prepare, load and layout objects pass
typed prelink with 11 records and six relocations. The original coordinator
stays pinned and leaves the reachable boot graph. Its helpers are reused
from the pinned source. The host test compares full output buffers on
12 real cases, checks provider arguments and ordering on 30 controlled
cases and rejects all 192 single-bit length mutations without accessing
the roots.

The original frame configuration above has 110 native objects, 144
external native calls and 21 direct assembly calls. The peak boot path
still needs 20,272 bytes and the required budget stays at 64,912 of
65,536 bytes. The 16-boot PC and Q35 suite checks 274 calls, offline
replay and 166 negative controls. It renames the init directory entry on
two test disks and checks a full-width −2 at phase 5 with a single lookup,
zero prepares and no user entry. Bad magic and ET_DYN reach phase 7 and
preserve their distinct diagnostics. The default image and full Linux
acceptance gates remain unchanged.
