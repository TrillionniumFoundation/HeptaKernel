# Actual public exported UAPI scalar and layout profiles
Thirty previously number-qualified genuine compiler profiles now consume the
original physically restored Kbuild exported header trees for 103 ordinary
public scalar width/sign/alignment and time/statx structure width/alignment/
offset constants. Each independently restored the actual prior exported bytes
twice, used the exact previously qualified compiler (LoongArch32 uses its
separately pinned LLVM32 tool), and emitted physical target ELF objects. We
did not execute the objects or any syscall, query a filesystem, or read
actual system/clock/device/identity state.

- 30 profiles x 103 fields = 3,090 observations, 60 real target compiles.
- 331 archived members, actual ELF class/machine/endian and MIPS/ARM/explicit
  LLVM32 and Hexagon-v60 tags; 13 distinct observed value vectors.
- All 160 fields of the ten older original raw-header shape witnesses
  match their exported-header equivalents; the prior reference is frozen
  by exact remote Git blob and retained bytes.
- Actual m68k modern timespec alignment 2, ARM OABI 4 vs EABI 8,
  x32 pointer/long 4 with kernel_long 8, SPARC64 legacy timeval usec width 4.
  These are observed layout facts, not compatibility or runtime claims.

Replay with `python3 replay.py` to decode actual archived ELF constants,
revalidate the prior original export tree and dependency rows, prior compiler
identities, exact old raw header reference and a real MIPS O32 object mislabeled
as N32 (reject). Each live profile also rejected a wrong ELF machine label.
The original Xtensa FSF target remains HOLD; original Hexagon v2 remains HOLD,
with explicit v60 independent. No physical architecture expansion or kernel
implementation/rewrite completion claimed. The separate nine same-namespace
compiler witnesses are not counted in this thirty-profile batch.
