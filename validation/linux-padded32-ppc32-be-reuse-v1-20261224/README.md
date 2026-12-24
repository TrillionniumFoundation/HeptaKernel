# Actual PPC440 BE reuses existing padded32 BE ABI (zero new exports)
Actual PPC32 BE target compiled the pinned original internal time structures
16 bytes/align8 and pair32/stride16, matching the existing SPARC32 padded
BE header/value contract. The first actual using generic powerpc64le cross
compiler -m32 -mbig-endian and default QEMU PPC CPU604 returned O0=0
but O2 signal4. Actual O2 disassembly has 41 VSX instructions (lxvw4x/stxvw4x).
This failed original scope is preserved losslessly; not promoted.

A separate explicit matched CPU lane uses real target -mcpu=440 -mno-vsx
-mno-altivec and QEMU -cpu 440 (the original named ppc44x Kconfig was
independently evaluated). Both complete cold original PPC32 BE C suites
replayed the existing SPARC32 deterministic 1,264-case transcript via
both exact existing 160 native joint providers; 96 no-write guards,
128 input-padding pairs. Actual O0/O2=0, changed expected=2, original
separate padding observation O0/O2=0 sentinel retained. Both cold raw C/ELF
and receipt identities coincide. HIA canonical zero pad is explicit policy,
not original padding byte semantics. No new HIA export, target-native HIA,
actual clock/user pointer/syscall dispatch, or generic default CPU claim.
