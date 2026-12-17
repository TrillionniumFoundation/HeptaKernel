# Linux software hweight: fixed source package

This package adds four unsigned scalar HIA exports corresponding to the fixed Linux software population-count functions. The original HIA source is retained verbatim. The 8- and 16-bit names still take the full unsigned 32-bit domain; the 64-bit function uses the x86-64 LP64 return ABI.

The mathematical proof covers every input, both Linux multiplier choices, the numerical 32-bit split branch, and the independence of unused high input bits. The separate SMT-LIB file has 14 counterexample queries expected to be UNSAT and four deliberately wrong alternatives expected to be SAT. No SMT solver has been run. No compiler, HIA interpreter or native test has been run for this package.

Original source encoding establishes `trap = 8`, `u32 = 3`, `u64 = 1` and contract 1. Four export records occupy `32 + 4 * 320 = 1312` bytes. The complete expected bytes are supplied as hexadecimal data, not as an observed object. The old preliminary effect-2 statement is retained in history and corrected by the original-source review.

There are no source imports, HIA calls, memory operations, loops or branches. The original compiler's four SysV wrappers each contain an internal call, so zero external relocations must not be confused with zero CALL instructions. The existing graph effect allowlist is unchanged.

`fixed-inputs.json` lists complete immutable sources and provenance. `compatibility/linux-sw-hweight-abi.json` defines the exact public contract. `compatibility/linux-sw-hweight-source-relation.json` contains the full C/HIA function mapping. `docs/linux-sw-hweight-proof.md` develops the all-input proof. The SMT plan and validation plan distinguish expected results from actual observations and leave tool/result identities unfilled until they exist.

The next source package will prepare exactly two calls to the original 58c compiler, complete ELF/metadata verification, and a separate ordinary userspace C ABI test. Those future checks preserve the original compiler timeout, fixed toolchain and artifact limits. Finite native tests complement the all-input arithmetic proof; neither layer alone establishes a live kernel replacement.
