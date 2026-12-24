# Direct C ABI consumer of the fixed ordinary pack

The opt-in ordinary scalar pack v5 has a reproducible C declaration header
at `compatibility/ordinary_scalar_pack_v5.h`, generated from all 124 exact
typed signatures (not inferred from untyped ELF symbols). Generate the
header with `python3 tools/generate_ordinary_scalar_pack_c_abi.py`. The
test runner verifies the checked-in header and generates typed direct
dispatch for the existing 4,991-row locked corpus.

The actual C executable is linked against each previously clean-built
ordinary graph ELF, not dlsym/ctypes wrappers. It has all 124 undefined
native symbols and 124 actual x86-64 JUMP_SLOT relocations, a plain
`DT_NEEDED=ordinary_scalar_pack.so` and local `$ORIGIN` runtime search.
The two consumer executables are byte-identical even though the forward
and reverse graph libraries differ. The same executable calls all 4,991
rows under a real protected 16KiB host pthread stack, 4KiB caller reserve,
read-only corpus and two tested guard faults. All results match in both
link orders. This uses the existing locked independent model corpus, not
new original-C coverage.

An actual wrong but same-ABI FLS graph library fails three comparisons;
a one-byte altered expected corpus value fails one. An invalid C call
arity fails compilation with no executable. None affects the original
libraries, graph or production. Exact binary identities, runtime
relocations and actual observations are recorded in the receipt.

Run `python3 tests/linux_ordinary_scalar_pack_c_abi_v1_run.py --help`
with the fixed clean-remote proof directory and a fresh output directory.
This is an ordinary external user-space C ABI integration test, not a
default kernel linkage change, physical/kernel callchain or whole-kernel
acceptance.
