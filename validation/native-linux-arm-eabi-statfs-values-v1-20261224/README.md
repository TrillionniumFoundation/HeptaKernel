# ARM EABI copied statfs projection, distinct 88 -> 84 wide branch
Actual ARM EABI original kstatfs is 88 bytes, public statfs is 64,
packed statfs64 is 84, and f_spare begins at 68. Unlike i386 84->84
raw copy, the original do_statfs64 different-size branch assigns the
named fields and zeroes output spare. The new HIA exports implement
88->64 existing narrow overflow rule and 88->84 assigned fields + zero
spare, with exact-length guards. Existing native32 read/write helpers
are reproduced from the frozen prior HIA generator; old source untouched.

Two complete independent cold physical native HIA/original target suites
had exact receipts. Each: 1,346 cases per provider, 289 original
overflow/no-write outcomes, 24 invalid-length guards, three actual
compiled mutants. Existing native32 prior provider matches all 673
narrow values with explicit compact input; old statfs64 raw copy differs
on 540/673 wide values (nonzero spare). Actual original ARM ELF32 EABI5 C
both modes O0/O2=0, changed expected=2. The fixed target-assembled binary
fixture has exact Python-model bytes and actual C struct row size/offset
assertions; both positive and negative full target ELF/object/source
artifacts are preserved. Only ordinary process termination is used.

Previous actual failures retained: initial isolated wide loop HIA compiler
exit2 (no output); helper-based equivalent recovered. First textual-fixture
stage original 15MiB artifact budget rejected; original C and all cases
kept, binary-row target fixture and exact per-stage gzip readback resolved
without changing budget. No actual filesystem, identity, user address,
permissions, device or API syscall. Physical ARM HIA remains HOLD. Two
new independent HIA exports, existing 160 joint provider not changed.
