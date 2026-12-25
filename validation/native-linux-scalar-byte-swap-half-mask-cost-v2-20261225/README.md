# Scalar byte permutations, matched original C cost

Each of two independent CPU8-affined ABBA/BAAB rounds executes 15,726,384 timed checked calls and 1,092,110 precheck calls on the full original 109,211 numerical values in original within-mode order. The common direct C caller uses the original generic fallback and builtin public O2 host configurations, with original split fallback also prechecked. All original C sanitizer/guard and candidate strict evidence remain pinned. Both exact old/new ordinary HIA objects pass all five strict limits before execution. No actual device or system actions.

Hot median speed factor old HIA / new HIA (A/B):
* 16-bit swap: 1.036 / 0.705.
* 32-bit swap: 1.102 / 0.848.
* 64-bit swap: 1.341 / 1.052 (both improve).
* 32-bit halfword swap: 1.107 / 0.825.
* 32-bit within-halfword byte swap: 0.887 / 1.081.

Only the 64-bit mode improves in both observations; other modes are mixed and a stronger universal speed claim is unsupported. Original C remains faster in every measured mode/profile, roughly 1.4–8.3x depending on paired result. Full raw timing and first-pass variation are retained. The candidate improves all five conservative ordinary stack bounds but does not qualify production adoption or full C performance parity.
