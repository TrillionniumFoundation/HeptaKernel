# Sequential-four ordinary bounded memcmp: matched original C cost

Two independent fresh paired runs each execute 995,112 timed checked calls and 46,070 precheck calls, on all 4,607 original defined memcmp rows (1,277 equal, 866 first mismatch at indices 0–3, 2,464 first mismatch later). The exact corpus, low three alignment bits of both supplied views, original extracted C bodies, result checks and unchanged compiler/source/object pins are bound by each receipt. All original C O0/O2/fast profiles agree with both HIA objects in prechecks, and the old/new strict decoder gates pass before any candidate timing. The compiler's direct wide load is not used; each group reads in order and returns at first mismatch. Original page/overlap/refusal/negative evidence is in the separately pinned two-cold semantic report.

Both observations use one allowed CPU (8) via taskset for the common checked C caller and fresh ABBA/BAAB processes; CPU is not an exclusive reservation. Timings include common stratum selection/result validation/clock and exclude canary/unchanged-input readback after each round. The C adapter maps only the already defined caller domain to the actual original C bounded comparison; no actual system or kernel path.

Hot median factors for old HIA divided by new HIA (A/B):
* Equal: 1.23x / 1.49x.
* First mismatch before lane 4: 1.33x / 1.31x.
* Later mismatch: 1.95x / 1.98x.

First-pass factors are mixed for early mismatch (0.98x / 1.19x); equal and later improve both observations. Optimized original C still faster for all strata: new/C approximately 7.7–9.2x equal, 8.2–8.6x early, 14.5–17.0x later. Retain old implementation and no production adoption or full-C-parity claim. Actual raw timing and checked hashes are retained in both receipts.
