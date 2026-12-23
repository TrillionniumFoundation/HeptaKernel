# Linux time64 supplied-value source qualification

This cohort qualifies five ordinary HIA value functions by interpreting their actual text against an independently authored Python integer/byte oracle. It does not compile HIA, execute machine code, read a clock, or implement a clock syscall.

The unique source-controls run completed 7 tests and 2,218 full-buffer vectors: ns-to-timespec 301; timespec-to-ns 160; validation 447; comparison 818; safe addition 492. Nine deliberately changed HIA texts produced the independently expected counterexamples. The pin-refusal and unknown-operation controls also passed. The two reused storage helpers reverse exactly to their complete pinned original functions. The final source contains 12 functions, 60 blocks and 262 IR instructions.

All 14 physical input files retained their complete bytes and POSIX modes. The audit records 86 project open attempts at 17 paths, including three absent bytecode-cache probes; it covers source snapshots, input copies, pins, imports and interpretation, and is not a minimal functional-read closure. The complete 2,218-row observation journal, all mutant texts, original source snapshots, pinned Linux source, independent oracle/cases, original requests/status/stdout/stderr, and unexecuted earlier source drafts are retained without truncation.

The contract preserves the pinned Linux coarse saturation at seconds >= 9223372036 and <= -9223372036, so arbitrary nanoseconds-to-timespec-to-nanoseconds round trips are deliberately not asserted. Comparison preserves the same-second nanosecond difference; status 0 with data -22 is distinguished from admission failure. Safe addition preserves (TIME64_MAX, 0) + (0, 1 ns) and saturates only when the seconds result overflows. These details are source semantics, not native qualification.

Mutable outputs must be valid, exclusively owned and disjoint from live inputs. Admission-before-write is a logical contract, not a hardware-atomic publication guarantee. No native compiler, object gate, decoder, library loading, subject call, privileged operation or guest was executed in this source cohort. Default runtime integration remains false and full Linux acceptance remains HOLD.

The archive starts with its complete manifest. The independent packaging readback compared every archived member byte and mode to its original file and fully reread the originals at the end. Packaging performs no model, interpreter or subject execution. The separately completed root oracle/model suite is not added to this cohort's counts.
