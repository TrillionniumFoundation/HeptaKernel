# Ordinary numerical width projection pair arithmetic — strict HOLD

Anonymous copied numerical 32/64-bit word sequence projection only.
The widening path and all fixed serialization helpers are unchanged.
The proposed narrowing path groups two consecutive 32-bit outputs to
reuse their identical mathematical 64-bit word offset, avoiding the
dynamic parity/offset recalculation. It retains independent read64
operations before each corresponding store (no caching or elided
reads), each original loop bound and final-word check, low-then-high
order, and original domain/shape masks. There is no actual bitmap,
memory address, resource, permissions or kernel state involvement.

Before any actual invocation, two independent cold builds of the
existing strict-qualified and new candidate are identical within
each pair. The old exact source/object reproduces SP3936 / engineering
15928 PASS. The new exact source/object has SP4240 / engineering
16840 HOLD in both images, above the unchanged 16KiB gate. This is a
static-only negative result: zero actual new or old calls, original C
runs, guards or timings. No acceptance or selected replacement,
no threshold or decoder changes, no further candidate tuning.

Existing original numerical and guard evidence remains historical.
