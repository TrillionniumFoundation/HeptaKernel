# Ready selector arithmetic C fixture

This source-stage packet tests the new `native_x86_ready_choose_bit_scan` scalar export through an ordinary C function call. It reuses the retained new ready object and the original qualified `native_linux_fls64` provider object. It does not repeat either HIA compilation or the provider's historical native campaign.

The reference enumerates circular distance and returns the first ready index. It validates count, cursor and outside bits before any shift. Invalid tuples return 65; a valid empty mask returns 64. Count 64 has a separate C mask branch. Every remaining shift is at most 63; circular index addition is at most 127. This is independent of the candidate's suffix masking, low-bit isolation and fls64 composition.

The nine fixed groups contain 345,052 planned target calls. Counts 1 through 12 exhaust every mask and valid cursor. Further groups check invalid widths/cursors, high bits, every one-bit position and its complement through width 64, and fixed-seed full-width samples. The last group follows 7,100 complete cycles across counts 1 through 8, checking each ready bit exactly once and the next cycle's first selection. Duplicate input tuples across groups are intentionally retained.

The C source uses three u64 parameters and a u64 return on Linux x86-64 SysV LP64. It does not use a loader API, device access, interrupts, task switches, or any stopped ordinary32 workflow. Compilation and execution are separate observations; `expected-recipe.json` records planned counts and has no runtime PASS claim. A later successful run must have exit zero, empty stderr, the exact group counts and cycle count, and consistent returned-status totals. Linked-byte verification must resolve the single ready-to-fls64 relocation while preserving every other HIA text byte and both complete metadata records sets.

Sources and object identities, group derivations and intended flags are in the recipe. Finite scalar behavior does not establish scheduler liveness, preemption, task ownership, whole-kernel integration, or a performance improvement. The provider implementation itself scans bits.
