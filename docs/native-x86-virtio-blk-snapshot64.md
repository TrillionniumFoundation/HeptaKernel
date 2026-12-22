# Native HIA snapshot at 64 MiB

The directory lease caller reserves a disk image at `0x4000000` (64 MiB).
The earlier snapshot entry admits only `0x800000` and also hardcodes that
address in its copy loop. Changing a fixture argument cannot relocate that
native operation.

`src/x86_virtio_blk_snapshot64.hepta` is a separate complete composition.
Its author binds the original snapshot, original read-only-capable legacy
driver and original composition tool to their published byte identities.
It reconstructs the complete 50,272-byte, 27-function input of the earlier
CPL3 campaign, SHA256
`27ce190007665ab4d696577f304f6efe24f0f7ff0d1292e984fce112acf6425a`.
The only changes are the entry's admission constant and copy-destination
constant: both become 67,108,864. Reversing those two complete lines must
reconstruct every original source byte. All 26 driver functions are
unchanged.

## Calling contract

The Kernel-profile export remains `f0` with five unsigned 64-bit arguments,
in the original SysV registers:

```text
f0(snapshot_address, snapshot_bytes, first_sector, sector_count, poll_budget)
```

A later complete linker may name this entry `native_ext2_snapshot64`.
The address must be 64 MiB, the sector count is 1 through 16,384, and the
buffer length must equal the count times 512. Poll budgets are 1 through
1,000,000. The original extent, capacity, failure propagation and timeout
semantics are preserved. Up to eight MiB of admitted, exclusively owned,
supervisor-writable identity-mapped RAM is required at 64 through 72 MiB.
This address choice is not evidence that the range exists or is available;
the real caller must bind it to boot admission and reservations.

The DMA reservation remains 36,864 bytes at 4 MiB, its payload remains at
`0x408200`, and the zero-initialized 256-byte device context remains at
5 MiB. The original driver contract, interrupt state, direction flag and
exclusive-device assumptions apply. The full contract is recorded in
`compatibility/x86-virtio-blk-snapshot64-abi.json`.

The snapshot must run while those exact device resources are owned.
Any caller that later repurposes software storage must first preserve the
completed metadata it needs and establish the separate device-lifetime
requirements for that reuse. A completed read does not itself prove that
a still-enabled device has relinquished DMA ownership. This component adds
no reset or quiesce operation. Failure or timeout retains the original
partial-output and outstanding-request restrictions.

## Reproduction

```sh
python3 -I -S -B tools/author_x86_virtio_blk_snapshot64.py --check
python3 -I -S -B tests/test_x86_virtio_blk_snapshot64_source.py
python3 -I -S -B tests/x86_virtio_blk_snapshot64_build_support.py \
  --kernel-compiler-dir /path/to/qualified/kernel \
  --output /new/output
python3 -I -S -B tests/x86_virtio_blk_snapshot64_build_support.py \
  --verify-report /new/output/report.json
```

The build uses the existing, unchanged Kernel compiler qualification and
lock. It records two native compiler invocations with empty PATH, complete
input, stdout, stderr and byte-identical ELF outputs. Its source snapshots,
eight compiler qualification files and saved verifier retain full identities.
ELF inspection requires the sole `f0` export, no undefined symbols and no nonempty
relocation sections (an empty .rela.text is retained).

These build commands do not invoke the privileged subject, a native gate or
a guest. The later guest graph must separately bind this exact object,
complete stack proof, RAM and mapping admission, device execution and every
lifetime transition. Source and compiler evidence does not select a default
runtime or close full Linux acceptance.
