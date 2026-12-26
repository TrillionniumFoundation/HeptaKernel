# A shared HIA entry for IST1 capture and stop reporting

The `--faultcall-compiler` option on `tools/build_disk_init_boot_observe.py`
requires `--fault-compiler "$KERNEL_TLB"` and `--stop-compiler "$bootcall"`.
The [bootflow profile](disk-init-bootflow.md) is one supported caller.
Omission retains the earlier transports and clock setting.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL_TLB" --output build/fault-tools --with-faultcall
bootcall=build/fault-tools/bootcall/compiler-rebuilt-2
faultcall=build/fault-tools/faultcall/compiler-rebuilt-2
python3 -I -S -B tests/test_disk_init_faultcall.py --faultcall-compiler "$faultcall"
```

## Ownership and stack bounds

The ordinary and unexpected-return tags remain zero and one. Only the
normalized first-entry IST1 frame address `0x440f30` selects the capture
provider. The interrupt prefix disables interrupts, reserves control space,
passes that frame in R9, clears the initial status and jumps to the existing
stop argument adapter. HIA checks both view sizes and the exact tag before
calling the unchanged capture object. It forwards the complete diagnostic
to the existing stop reporter. Malformed tags return EINVAL without writes.

The build reproduces the earlier tagged object in `native/091-stop-start.o`
and links `fault-stop.o` at slot 91. Its contract 22 uses `.hia.qabi` and
`HIAFTW01`. The checker binds both relocations, the complete loaded text,
the normalized exception prefix, the outer adapter and both providers.
The outer call retains 208 bytes of exception data and uses 16 bytes for
alignment and R12. The nested capture and report calls add 624 and 1,024
bytes of live caller stack respectively. The measured bound is 4,016 bytes.
With the existing multiplier and reserve this requires 16,144 of 16,384
bytes. Nested faults and NMI recovery remain outside this proof.

## Verification

The 16-profile toolchain rebuild and offline verification passed. Host probes
passed 15,376 checks without executing privileged code. The 120-object
bootflow combination has three direct assembly calls and 169 external native
calls. Its boot bound remains 20,432 bytes. The syscall and callback bounds
are 57,904 bytes each.

On Q35, a one-nanosecond instruction clock produced repeated trace entries
separated by a QEMU stop-before-execution message at the disk provider.
The shared profile uses a fixed two-nanosecond clock for both boards.
All raw trace records still count. The new profile passed 20 fresh PC/Q35
boots, 804 calls on replay and 3,548 rejection checks. The earlier bootflow
image also passed replay and its control suite. Full Linux acceptance remains
on hold.
