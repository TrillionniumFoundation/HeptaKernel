# Ordinary single-pass numeric polynomial feasibility trial (HOLD)

The new opt-in candidate attempts one-pass checked scalar calculation
with private i64 MIN sentinel. Every legitimate MIN result is ambiguous
and routes back to the independently qualified v23 two-pass checker;
the internal sentinel is never a public status or output. Invalid
arithmetic likewise falls back, preserving original no-write semantics
in intended algorithm. No actual semantic qualification claimed.

Two real compiler/link/unchanged conservative stack measurements:
r1 raw4672=>18136, r2 shared signed multiplication range bound
raw4896=>18808. Both fail original 16KiB planning gate; no relaxation,
no adoption, no claim of correctness or performance. Exact candidate
source/object progression retained. The already qualified v23 and v22
are unchanged. Only ordinary numeric copied values, no actual kernel
memory or production effects.
