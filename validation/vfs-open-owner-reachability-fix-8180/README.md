# Broad-owner unreachable-block repair

The original lowered views source `2343fe7bca9feda5e0f815b806a728534808d119` contains one unreachable basic block, `badfd`, inside the newly extracted `owner_existing_lifecycle` helper. The unchanged compiler's `check_graph` rejects any such block with internal `fail(w,43)`. ROOT separately reported the failed original15 first compilation; its original receipt is not rewritten here.

This revision deletes only that 235-byte block. The helper's nine reachable blocks and the other 81 functions remain byte-identical. The caller retains its real bad-fd handling and ordered writes. The raw source and its existing views header transformation each have one complete, reversible context patch.

A text-only scan checks all 82 function CFGs: the original has exactly one unreachable block, while all 569 revised blocks are reachable. It also checks targets, forbidden entry back-edges and SSA declaration uniqueness. Node-charge arithmetic is 43,710 before and 43,669 after, both below the unchanged 262,144 limit. Four deliberately invalid text controls are detected. The related RWF views source was separately scanned and has no unreachable block.

These are static text and ordinary data checks. No HIA program, compiler, object, Analyzer, native fixture or guest was executed by this repair task. New compiler, object and stack results remain null until ROOT's independent new-directory run. The old raw source, old compiler input, prior static package and failed compilation remain preserved.
