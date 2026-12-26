# Checkpoint 253: HIA current-frame predicate

The new f27 takes five full-u64 arguments: current frame, stack top, code begin, code end and task index. It appends to the repaired f2 parent and preserves all 27 parent functions. Two exact source edits reconstruct and invert the complete source.

Task 0/1, bounded code interval, full f9 frame geometry and exact current=top-160 precede the first memory observation. The predicate then retains the original saved RIP/RSP, full CS24/SS16, saved IF bit and fifteen full-width GPR conditions, including short-circuit observation order. It preserves the original condition scope; downstream terminal flag validation remains separate.

Root reproduced the entire 13,595-check author result and its separate 17,474-check shape result. Root separately reproduced the entire 42,942-check independent result, including 14,874 type/SSA checks. The independent checker does not invoke the author models or project parser. Every full body, expected result and original-record capsule is resolved through row-map.json.

The independent byte model and independently extracted assembly conjunction cover all 438 inputs: 64 ones, 374 zeros and 208 numeric refusals before any frame access. The results retain 2,976 CAS observations, 42 matching-zero writebacks, 8,760 full byte/word comparisons and all 32 corrected ISA addresses. The f27 closure is 252 IR, 49 blocks, two frames and at most 20 CAS observations. The whole unit remains within the original limits, with 54 assignments per block and 12 physical parameter words at maximum.

CMPXCHG is an RMW requiring writable mapped memory. Field refusal may follow a CAS prefix; mapping faults do not become ordinary zero returns. A retained finite interference example returns1 while neither the initial nor final complete frame satisfies the conjunction. Word-by-word observation therefore does not establish a simultaneous snapshot. Stable frame contents, actual IRQ origin, physical mapping/lifetime, caller ownership, terminal completion and default adoption remain open. No compiler, HIA/VM, native/guest, raw entry or producer execution occurs in this review.
