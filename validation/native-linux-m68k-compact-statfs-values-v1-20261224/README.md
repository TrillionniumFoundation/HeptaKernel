# Actual M68K compact BE statfs (84-byte raw branch)
Actual m68k target C compiled original pinned kstatfs84/alignment2,
statfs64-byte record and statfs64-size84; unlike SPARC32 BE padded kstatfs88,
native statfs64 raw copy is exactly84 bytes. Unlike ARM EABI LE 88->84,
the original equal-size branch preserves all spare bytes. Two new HIA
functions are explicit exact-length BE compact projections generated
directly from the old proven BE field/overflow author and helpers with
only the actual width specialization. No duplicate target runtime code.

Two full cold suites reproduced the exact receipt/native and target C
artifacts. Each 1,346 supplied cases/provider, 289 overflow/no-write, 24
invalid-length guards, four actual compiled mutants including wrong tail
copy extent. Original target m68k ELF32 BE C both modes O0/O2=0, changed
expected=2. Existing padded BE narrow HIA matches all 673 after explicit
padding adapter; prior wide provider raw88 is directly guarded against
all 673 compact84 inputs. Target-assembled fixture data exactly matches
the original deterministic model bytes and actual C row size172/offsets
4 and88. All cold ELF/object/fixture data archived losslessly.

No actual filesystem, devices, real identity, permissions, user memory or
syscall calls. Ordinary QEMU test process termination only. Current prior
160 joint stays unchanged, these two new independent exports and the two
new ARM EABI exports are not yet jointly qualified; 164 independent.
Physical m68k HIA remains HOLD.
