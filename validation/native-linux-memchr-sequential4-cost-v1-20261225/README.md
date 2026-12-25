# Forward and inverse anonymous supplied-byte sequential search: matched original cost

Two fresh paired CPU8-affined observations each execute 3,341,952 timed checked calls and 174,060 precheck calls. All 17,406 original defined rows (8,703 forward, 8,703 inverse) are retained with their original low-three-bit input alignment and order within each of six strata. Counts are 1,321 forward missing, 1,795 forward hit before index 4, 5,587 forward later hit, 1,227 inverse missing, 6,548 inverse early hit, 928 inverse later hit. All three original C configurations precheck identically against both HIA variants. Fixed compiler/source/object identities, actual original C bodies, original semantic report and strict prior stack gates are bound. Caller checks every result, input and canary after each round, with readback outside the measured interval; grouping in the caller is shared across variants. CPU affinity is not a guarantee of exclusive CPU ownership.

Hot median speed factor (old HIA / new HIA), both independent rounds:
* Forward missing: 1.57x / 1.64x; forward early 1.06x / 1.04x; forward late 2.22x / 1.92x.
* Inverse missing: 1.64x / 1.20x; inverse early 1.06x / 1.10x; inverse late 1.97x / 2.22x.

First-pass early or inverse-missing performance is mixed. Original optimized C remains faster in every observed stratum; the original fast-multiplier/unaligned C profile is approximately 3.5–111x faster depending on stratum and round. Full raw measurements, distinct original C configurations, and checksums are retained. The exact 16 KiB strict gate, original guard/refusal/negative evidence and old implementation remain unchanged. No actual system, kernel, device or production performance claim.
