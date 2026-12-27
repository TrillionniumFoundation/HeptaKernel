# Monotonic time through the x86-64 syscall entry

This opt-in Multiboot image exercises a single address space and one
thread. LSTAR points at the native HIA capture entry. The HIA setup,
user transition, callback and PIT code are rebuilt twice and checked
against the linked image. The existing assembly fixture supplies the
early boot environment, user requests and final register observation.

Each PC and Q35 boot issues 29 real SYSCALL instructions. The test reads
CLOCK_MONOTONIC with 228 and checks nominal resolution with 229. The
guest time origin is channel 2 enable. The PIT runs at 1,193,182 Hz and
the interval expires at 60,000 ticks. Time reads outside this interval
return EAGAIN. Resolution is 839 ns. The seconds field is necessarily
zero within this window. Other clocks are outside this profile.

The caller installs one trusted kernel GS descriptor. It provides the
stack top at offset 8, call count at 16 and the base of an exclusively
owned, mapped writable user page at 24. A 32-entry sample log starts at
256. The callback checks the frame position, selectors and the entire
16-byte destination. The ABI permits an unaligned timespec. The HIA
backend requires aligned 32-bit stores, so the unaligned path preserves
both boundary words around the 16 result bytes. Concurrent writers,
page remapping, faults during copy and general multi-page user access
are outside this test.

The full returned page is compared against expectations, including all
guards, errno values and the preserved R14 marker. The Linux reference
compares return values, output boundaries, normalization and time order
for 25 calls. Four addresses outside the guest window are checked only
in the guest. Host resolution and absolute timestamps are machine
dependent. The assembled stimulus contains one SYSCALL site in a loop
and no return trampoline.

```sh
python3 -ISB tests/test_x86_pit2_syscall_v1.py \
  --kernel "$KERNEL_COMPILER" --capture "$CAPTURE_COMPILER_DIR" \
  --user "$USER_FRAME_COMPILER_DIR" --qemu "$QEMU" --output "$NEW_DIR"
```

Build the two compiler directories with
`tools/bootstrap_hia_syscall_capture.py` and
`tools/bootstrap_hia_user_frame.py` using the Hepta commit from
`compatibility/hia-kernel-toolchain-lock.json`. For replay pass
`validation/x86-pit2-syscall-20261226` as output and add `--replay`.
Replay still checks the native object identities and the Linux reference.
Continuous timekeeping across timer expirations, integration with disk
init and other clock IDs remain open.
