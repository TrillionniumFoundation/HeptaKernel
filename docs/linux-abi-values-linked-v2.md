# Unified native ABI-value provider replay v2 (46 exports)

This independently extends the prior fully qualified
`linux-abi-values-linked-v1` lane, whose historical source lock, receipt,
test and 40-export provider identity are unchanged. The additional
six-export original Linux times/tms supplied-value unit is linked
physically alongside the previous seven objects. The fixed source head is
`9178226e2d34d3240ab059451dd02f6326564d0f`.

Eight exact independently qualified native objects produce one ordinary
shared provider with **46** exact exports, no extra/missing roster entries
or undefined object symbols, and no shared dependency entries. Two cold
compilations/links yield byte-identical provider bytes. 41 fixed repository
files and 42 distinct original Linux files are checked against the source
lock, as are the historical v1 source-lock bytes, compiler, QEMU and new
official 32-bit GCC libgcc.a.

All eight original full native / C / ELF32 reference suites are actually
replayed through the unified provider by replacing only their original
positive loader. Each original transcript hash and all original receipt
fields remain exact, except the intended pair-link full-provider ELF identity
in two original pair tests. Each original compiled mutant and original
ELF32 witness-negative is re-executed. The new suite has all four exact
original HZ configs, dual-width C references, and genuine QEMU i386 ELF32
execution linked with the official SHA-pinned libgcc.a.

Previous seven case groups per provider: 272,640; new times group 16,284.
Total 288,924 summed original case groups per linked provider, including
chain/pair groups with multiple calls, and 1,089 no-write guards. These
are not unique cases across differing scope definitions, or implemented
syscalls. Additional rejection controls are wrong compiler, wrong QEMU,
wrong libgcc32, wrong fixed repository source, wrong original source,
actual link missing one object, and same-roster wrong compiled provider.
The latter retains all 46 symbol names but fails the exact bytes and actual
x32 boundary behavior.

No live clock/task/FS/address/permission reads, actual API syscall
execution, real usercopy or default dispatch changes. Actual ELF32 reference
execution remains QEMU user-mode, not physical IA32 qualification.

```sh
python3 tests/test_linux_abi_values_linked_v2_native.py --linux-root /path/to/pinned-linux --compiler /path/to/pinned-disjoint-compiler --qemu-i386 /path/to/pinned-qemu-i386 --libgcc32 /path/to/pinned-libgcc.a --build /tmp/abi-linked-v2-qualification
```

Actual receipt: `compatibility/linux-abi-values-linked-v2-local-receipt.json`.
