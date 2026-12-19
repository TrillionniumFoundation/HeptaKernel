# Rolling PIT elapsed timespec64 source

This separate HIA candidate accepts two ordered active epochs and an independent
epoch limit through UINT64_MAX-17. It returns a normalized, nonnegative timespec64
lower-bound pair in exactly 16 output bytes. Short views return 2, invalid numeric
inputs return 1, and success returns 0. Refusal paths perform no stores.

For w=max(last-first-1,0), F=1193182 and C=58976, split w=q*F+r.
Compute seconds=q*C+floor(r*C/F), then derive nanoseconds from (r*C) mod F.
Every implemented intermediate fits u64, and seconds fits signed64. The combined
nanosecond count is never formed. The derivation contains all bounds, the complete
source, both exact copied output blocks and 18 mathematical reference pairs.

The original 512-quota component and its qualified object remain unchanged.
The new export has no imports. Its two output blocks come from the complete
linux_ns_to_time_pair source; the admission and arithmetic are new HIA source.

A physical time interpretation requires successful active observations from the
same generation, original PIT timing/normal-completion premises and exclusive
ownership. Terminal E==limit is not an active sample. Read-count limits and
sampling/liveness obligations remain. This source has not been compiled or
executed; default callers, catalog counts and whole-system gates are unchanged.

See abi.json for exact interface and output semantics and source-derivation.json
for the source relation and integer argument. Independent source review, new
static observation, compiler/object checks and consumer adoption remain separate.
