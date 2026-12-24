# Independent non-x86 compiler route audit (ordinary anonymous scalar probe)

Fixed public Hepta revisions: observed main `62649f3b05e84ef1309837de52958ca6df8fb923`, and historical HeptaKernel compiler upstream pin `f33d8da316de8fdf27b504371f1a5310997ff548`. Repository paths and exact Git blob identities, including the eight old-pin 404 observations, are in the source lock.

## Separate routes, not interchangeable compilers

| Route | Exact evidence | Qualification boundary |
|---|---|---|
| Historical f33d8da3 selfhost | selfhost source and build documentation explicitly target Linux x86-64 ELF, LP64 | Existing HeptaKernel qualified x86-64 disjoint overlay/compiler lock untouched; no ARM64 selfhost admission. |
| Historical f33d8da3 LLVM AArch64 | fixed LLVM producer source declares aarch64-unknown-linux-gnu and AArch64 object profiles v1-v8, uses external Clang | LLVM-generated A64 object profile is not direct machine emission or selfhost. Not executed here. |
| Observed main Linux AArch64 direct | current `hia_program_aarch64_direct.py`, A64 encoder, ELF writer and API/registry declare explicit hosted Python object producer for admitted primitive Core v1-v8 | Actual direct A64 instruction bytes, no LLVM/assembler/C/Rust/linker in the producer; hosted Python admission/publication, not selfhost. No current completed runtime acceptance. |
| Observed main hosted macOS/Android ARM64 scalar | reviewed documented explicit finite one-function/block object routes; Mach-O macOS and ELF Android targets | Separate object containers and host custody; no interchangeable HeptaKernel Linux compiler or physical target claim. |
| Observed main selfhost | current source and documentation retain x86-64 Linux LP64 | No ARM64 selfhost. |

The queried direct A64 main source/docs did not exist at the exact historical pin (eight actual Contents API 404s). This is not a global claim about every legacy branch. The historical 2026-12-11 main A64 QEMU evidence describes 467 finite cases and 34 assembler controls; it is not transferable to current main: 24 of its 36 declared source SHA rows match this fixed current source recovery; 12 differ or are absent. Current source identity comprises a newly verified 52-file declared closure plus exact API and package initializer (54 Git blobs, 674153 bytes). Historical reports and current object emission are separate evidence.

## Actual Dot object probe

Through the unchanged public Core API `build_core(..., backend="aarch64-direct", target="aarch64-unknown-linux-gnu")`, two independent fresh hosted processes generated identical 1080-byte ELF64 little-endian AArch64 ET_REL objects for one explicitly supplied anonymous unsigned arithmetic function. The child refused external processes and LLVM/x64 producer imports; published receipt itself says direct machine code true, no assembler or LLVM, selfhost false, native execution qualified false. Actual exact wrong target, kind and external-linker selections refused without output. The initial direct-emission object matched the public API object; the initial observation command had a receipt-field print typo after successful output, not a successful end-to-end invocation.

Using the fixed existing GCC14.2/binutils2.44 cross tools, independent C caller/reference O0 and O2 objects were built for AArch64 and each linked with that exact emitted object into a real AArch64 ELF64 executable, no undefined symbols. The fixture's standalone host unsigned C/reference model returned success on 164 anonymous supplied pairs per optimization. The two target executables were **not executed**: actual A64 original C versus HIA value differential remains HOLD. Target binaries are archived as unexecuted emission/link evidence, never reported as machine runtime acceptance.

## Execution tool budget

The previous exact static QEMU AArch64 executable exceeded the unchanged 15 MiB stage limit (16,661,520 bytes); that HOLD survives. There is no pre-existing executable candidate on this Dot. A separate official Bookworm dynamic QEMU candidate was examined without installing or running it. Official Debian InRelease was actually verified with the system archive keyring; the package index matched the signed SHA-256. Its exact qemu-user package metadata lists libc, libcapstone4, libgcc-s1, libglib2.0, libgnutls30, libnuma1, liburing2 and zlib. The signed capstone package itself matched its SHA; its stream-inspected library member is 6,663,072 bytes. The required existing subset of the current Trixie-host dependency closure contains 18 distinct actual library files totalling 13,214,224 bytes. Their sum is already 19,877,296 bytes, before the QEMU executable or liburing2, exceeding 15,728,640. The separately pinned dynamic candidate was not downloaded or executed after this lower-bound failure. This is a measured rejection of the candidate on the existing host, not a proof about all alternate complete dependency roots. Verification uses only signed official metadata and precise local dependency identities, not a claim that the candidate binary was run.

## Remaining independent gaps

- Recover a legitimate complete AArch64 execution toolchain within the original stage budget, or a separately authorized native target lane with real evidence and its own scope. Do not silently lift the old gate.
- Cross-target value/ABI/refusal execution, current exact code identity, and independently verified target caller/ordinary stack budgets must be established before any native target claim.
- The current hosted Core backend is **not** the fixed-disjoint HIA compiler language/ABI or HeptaKernel backend. Any conversion or integration would be a separate reviewed implementation and qualification, not inferred from successful one-function A64 object emission.

No live kernel, actual state, object input parsing, privilege or device behavior was tested. No Hepta source or HeptaKernel default dispatch/compiler lock changed. No target HIA physical qualification is claimed.
