# Single-mask ordinary numeric reversal: original C matched cost

Two fresh CPU8-affined ABBA/BAAB observations each execute 15,024,960 timed checked calls and 834,720 separate precheck calls, across all 104,340 original defined ordinary numeric rows (3,393 / 68,673 / 16,137 / 16,137 across reversal modes). Within each mode the original order and all expected values remain unchanged. The common direct function-pointer caller uses the exact original O2 constant C profile and original O2/fwrapv generic C profile. Strict generic signed-UB values are not measured as strict generic C. The original full sanitizer correctness/control receipt is separately pinned. Both original/new ordinary HIA objects pass the complete conservative 16 KiB static gate before any timings. CPU affinity does not guarantee exclusive CPU availability.

Paired hot median factors old HIA / new HIA (round A / B):
* 8-bit reversal: 1.477x / 1.499x, both improve.
* 16-bit: 1.057x / 0.947x, mixed.
* 32-bit: 0.999x / 1.021x, near equal.
* Four 8-bit lane reversal: 1.021x / 0.808x, mixed/slower.

The original C profiles remain faster in all observed modes (roughly 3.1–6.9x). The source simplification reduces the conservative ordinary stack bound for every entry, but only the 8-bit hot improvement is stable in these two measurements. Raw cost and first-pass metrics are retained. Keep all old qualified variants, no whole-C-parity or kernel/production acceptance.
