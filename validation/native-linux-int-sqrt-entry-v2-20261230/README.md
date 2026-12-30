# Integer-square-root scalar Make entry

The complete original-C component qualification is published at
[`54d1865a`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/54d1865a265657559ec557caedf2c72dfffed1ef).
This entry adds the two square-root domains to the existing scalar Make fragment.
`qualify-linux-int-sqrt-v2` runs source, model and C provenance checks, the original
native build and complete execution, followed by audited saved replay.
`replay-linux-int-sqrt-v2` reads the original campaign through the same driver.

## Actual entry checks

Four Make dry runs check qualification and saved replay through both the root
Makefile and standalone fragment. They retain every command and argument,
including paths containing spaces. A fifth dry run checks the combined
`qualify-linux-scalar-v2` target: its complete command sequence equals the
previous reciprocal-scale sequence followed by the square-root sequence.

An actual root `make replay-linux-int-sqrt-v2` exits zero in
13.211214605005807 seconds. It rechecks all 15,370 original HIA and 15,370 original
C observations, including the eight compiled incorrect subjects. The C calls
retain their distinct unsigned-long64 and u32 result types, and the wrong HIA
return 4,294,967,296 remains a complete u64 value.

The execution audit contains exactly eighteen permitted static decoder
subprocesses and zero rejected attempts. Replay adds zero target calls,
subject compilations, target library loads or guest executions. The original
native report and all 123 qualified source inputs remain byte-identical.
The 113 source inputs of the previously qualified reciprocal-scale component
also remain unchanged.

`check-entry.py` retains the complete entry check. `entry-review.json` binds the
exact Makefile, scalar fragment, central documentation, README, coverage ledger
and checker. The original command array, process result, stdout, stderr, saved
replay report and execution audit accompany it. `source-review.json` records the
combined-target check and the precise coverage review.

## Coverage and default selection

The README now lists eighteen completed component batches. The coverage ledger
adds checkpoint 284 for this component and records the HIA source and immutable
qualification receipt under `lib/math` and `include/linux`. The former covers
the selected `int_sqrt.c` implementation; the latter covers its selected math
header interface. Both family obligations remain `IN_PROGRESS`. Other family
rows, gate values, syscall rows, inventory identities and whole-Linux completion
flags retain their previous values.

The root Makefile is unchanged. Its `all: production-kernel` selection continues
to use runtime102. The scalar fragment retains reciprocal-scale qualification
and replay while adding the square-root targets. Default-runtime adoption keeps
its separate original execution and image-continuity requirements.
