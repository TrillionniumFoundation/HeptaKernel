# Native HIA stop coordination in the disk runtime

The disk runtime now calls the existing `native_disk_init_stop_start` HIA
coordinator at the common fatal sink. The coordinator publishes the fatal
status and stopped state, records the stop observation, and invokes the
original privileged reporter. Its caller is the 94th native object; the
complete 93-object predecessor remains the prefix of the final link.

## State transition and ABI

The coordinator receives the existing mutable 512-byte runtime, the existing
mutable 16-byte stop observation, and the original full-width RAX status.
Those two views and the scalar occupy five machine arguments: runtime
address/length in RDI/RSI, observation address/length in RDX/RCX, and status in
R8.

It checks both exact lengths before its first payload access or import call.
The admitted transition proceeds in this order:

1. Store the original status at runtime byte 24.
2. Set the stopped word at runtime byte 120 to one.
3. Increment observation byte 0 modulo 2^64.
4. Read the existing phase at runtime byte 16.
5. Call the original `native_disk_init_stop_report(phase, status)`.
6. Store the reporter's complete result at observation byte 8 and return it.

The phase is preserved, as are the other 496 runtime bytes. The reporter
retains its original port-writing and formatting behavior. Invalid view
lengths return -22 before either root or the reporter is touched.

## Assembly boundary

The complete fatal envelope is 51 bytes in each loaded format. It disables
interrupts, saves R12, captures the original RSP in R12, aligns RSP to 16
bytes, copies the incoming RAX to R8, reloads both view addresses and exact
lengths, and calls the coordinator. On return it restores the original RSP
and R12, then enters the existing CLI/HLT loop. Every coordinator result
reaches that same terminal sink.

The assembly no longer publishes the status, stopped flag, stop count, or
reporter result. The retained `stop_report_*` boundary labels describe the
transport and stack restoration; the actual direct callee is now
`native_disk_init_stop_start`. The new `stop_start_arguments_site` marks
the 27-byte five-argument sequence. The full envelope, both relative view
addresses, the exact call target and the halt loop are checked against both
ELF64 and the bootable ELF32 image.

Both mutable roots keep their original unique readable/writable PT_LOAD
owners. They are disjoint, outside all four active stacks, and unchanged in
size. No resident allocation, physical reservation or stack capacity is
added.

## Original compiler and provider ownership

This coordinator uses the released
`hepta.hia.program.bootcall.v1` compiler and contract six. Its
`.hia.babi` records are checked with the existing bootcall contract reader.
The component consists of one coordinator object and its original reporter;
the final runtime appends only the coordinator and reuses the single
complete reporter already present in the predecessor.

The runtime wrapper verifies the entire reporter object, including its source,
compiler identity, text and export. The complete caller text has exactly one
permitted import relocation to that reporter. After that relocation is
resolved, both final ELF formats must contain the complete expected caller
and provider text and the exact bootcall metadata. The unchanged ordinary
native graphs retain their original sizes. This is an explicitly checked
bootcall-to-kernel composition; its receipt does not claim the separate
general mixed-profile prelink gate.

The runtime cache identity includes the additional bootcall compiler
directory. The workflow obtains it through the pinned
`tools/bootstrap_hia_bootcall.py` chain after the required ordinary and
view compilers.

## Stack and execution evidence

All three machine-code stack analyses select `hia-stop-start-v1` explicitly
and traverse the coordinator and original reporter. The older
`original-direct-stop-report-v1` envelope remains an explicitly selected
format for its original image. No format fallback is accepted.

The independently recompiled original component has a transitive
coordinator stack bound of 3,784 bytes and a reporter bound of 2,584 bytes.
With the existing 176-byte fault frame, alignment allowance and CALL return
address, this stop branch requires a maximum live debt of 3,984 bytes.
The unchanged policy gives `3 * 3984 + 4096 = 16048`, within the original
16,384-byte fault stack. The integrated proof must independently recompute
the maximum over all current fault paths and bind the actual final image.
The boot and syscall proofs remain mandatory under their original capacities
and reserve policy.

The retained host suite uses a controlled nonprivileged reporter to observe
the transition order, exact view shapes, full-width values and refusal
behavior. It never executes the real privileged reporter on the host.
The runtime binding suite independently checks the complete final transport,
roots, provider reuse, native metadata, predecessor inventory and all three
stack receipts. Its modified-image controls are parsed, never booted.

The real stop-path guest suite retains both PC and Q35 normal-stop and fault
runs, the 176-byte IST frame check, saved R12 and return-address checks, the
untouched low fault-stack reserve and wide status observations.

```sh
make test-native-disk-init-stop-start \
     test-disk-init-stop-start-binding \
     test-disk-init-boot-stack test-disk-init-fault-stack \
     test-disk-init-syscall-exit-stack test-disk-init-stop-paths
```

The full workflow preserves the 88 predecessor targets and adds the two
stop-start targets. Original-component, static binding and actual guest
outcomes are recorded separately for the exact current source. The existing
single-BSP execution discipline remains in force; the full Linux acceptance
gates remain open.
