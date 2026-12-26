# No-return HIA stop entry

The optional `--haltstop-compiler` replaces `--stopvector-compiler`
with `--bootpair-compiler` enabled. The paired boot result already
supplies the status in RAX and the source tag in RDX. The callback
refusal clears RDX. The IST1 fault supplies its live frame there.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA_INPUT" --kernel-compiler "$KERNEL_COMPILER" \
  --output "$OUTPUT" --with-stopvector --with-haltframe --with-haltstop
python3 -I -S -B tests/test_disk_init_halt_stop.py \
  --haltstop-compiler "$OUTPUT/haltstop/compiler-rebuilt-2"
```

## Machine contract

Contract 30 in `.hia.5abi` declares zero exported results. The compiler
rejects an ordinary return, an internal call to the entry, and a
privileged halt without the required effects. The HIA owner validates
the inputs, calls the existing capture and reporting providers when
appropriate, records the reporter result and executes `trap halt`.
An invalid input shape also halts without attempting publication.

The assembly transfer loads RDI with the four-word view vector and
jumps directly to the HIA export on a 16-byte aligned stack. The export
saves RAX and RDX before reading those words. It pushes RBP and reserves
144 bytes. The tail jump reaches the private body at RSP modulo 16
equal to 8. Neither jump pushes a return address. Each is recorded
explicitly and checked in both images. The compiler generates no
wrapper return, and no assembly halt or stop-return markers remain.

There are two remaining assembly CALL instructions in this 120-object
configuration, to bootflow and the callback frame. The stop transfer
is recorded separately. Capture and reporting retain their real calls
at stack depths of 608 and 1,008 bytes before their return words.
The fault maximum falls to 3,984 bytes plus the existing reserve policy,
requiring 16,048 of 16,384 bytes. Boot and syscall maxima stay at
18,400 and 56,944 bytes. The sealed original fault checker is unchanged.

## Checks

A combined rebuild reproduced 35 native stages and the saved receipt.
The compile-only stop test rejected 69 altered programs. The PC and
Q35 campaign passed 20 new boots and replay, checking 1,312 calls,
16 stop transfers, 16 tail jumps and four process exits. QMP checks
the live view words, both original scalars and final halt RIP.
All 45 control groups passed with 12,104 rejection checks.
The previous terminal callback profile replayed all 20 cases and
12,071 negative checks. Full Linux acceptance remains on hold.
