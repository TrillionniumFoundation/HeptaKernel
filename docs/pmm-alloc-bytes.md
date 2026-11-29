# Experimental native byte-sized PMM allocation

This candidate adds opcode 9, `ALLOC_BYTES(size_bytes, 0, 0)`, to the
existing single-owner PMM. The request and reply retain their 32- and
16-byte formats. For a positive size the PMM directly calculates the
4 KiB x86-64 Linux allocation order and runs the existing
`ALLOC_RUN(run_pages, run_pages, 0)` machinery, including state validation
and the all-or-nothing first-fit bitmap commit. Both optional words must be
zero. A malformed size or reserved word yields the existing
`INVALID_ARGUMENT` without touching state. A valid but unallocatable run
yields `NO_MEMORY`. The success reply contains the physical start address.
The caller retains the order to issue `FREE_RUN` later.

This is an additive candidate to the native PMM, not a Linux buddy
allocator, a kernel boot-path migration, a new runtime authority or SMP
ownership. Existing opcodes 0–8 and the unknown opcode path are unchanged.
It does not clear pages on allocation, change firmware or permission
requirements, or provide a new deallocation policy.

## Independent native execution

Acquire the untouched `src/kernel.hepta` from exact base
[15521598](https://github.com/TrillionniumFoundation/HeptaKernel/blob/15521598a2f5557cbd955141f8f5316e118720fc/src/kernel.hepta)
and the locked Linux header described in [alloc-order.md](alloc-order.md).

```sh
python3 tests/test_pmm_alloc_bytes.py \
  --compiler "$PWD/.toolchain/compiler/native-compiler" \
  --linux-getorder /path/to/getorder.h \
  --parent-source /path/to/original-kernel.hepta
make test-native HEPTA_COMPILER="$PWD/.toolchain/compiler/native-compiler"
```

The candidate and exact parent are separately compiled twice under empty
PATH. The test independently computes each order using the unmodified Linux
header and a separate Python integer model. It compares every reply and
complete state bytes between native opcode 9 and exact-parent opcode 4 with
the independently derived inputs, while also checking the set-based
allocator model. The pre-existing native suite separately replays opcodes
0–8 unchanged. No QEMU execution or Linux gate credit is claimed.
See [pair evidence](../validation/pmm-alloc-bytes-20261129.json) and
[retained native suite](../validation/pmm-alloc-bytes-original-suite-20261129.json).
