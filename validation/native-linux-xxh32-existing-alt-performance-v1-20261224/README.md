# Existing ordinary XXH32 alternative — cost

The existing candidate and its strictly smaller-stack alternative are unchanged. All 4,420 original supplied numerical byte-value rows (8,533,604 logical bytes) reproduce the historical transcript digest; 12/12 inputs match immutable remote #438 c83e112ffa1eb36fd31242870a6c60bfc9c1f3f9. The original constant/macro/body byte identities and padded C backing are preserved. Two cold HIA compilations for each source match the existing object pins.

Actual original C O0/O2/UBSan and both native profiles give 44,200 checked calls. The common C caller also executes 24 fresh ABBA/BAAB measurement processes with 424,320 checked calls, including first passes; each result is checked in the timed loop, and all immutable backing bytes are compared after each round outside it. First pass is fresh process, not cache flush. Direct C assumes the original defined domain and the HIA objects retain their additional preflight; native-only null-empty and malformed refusals remain historical, not benchmarked as original C.

Old-to-alt paired hot medians: 16,731.86 vs 13,816.69 ns/call (1.21x in that pairing). C-to-alt: 1,337.29 vs 20,701.57 ns/call (15.48x slower). C-to-old: 750.61 vs 16,275.49 ns/call. Timing variability across pairings is significant; no stable speedup guarantee or promotion claim. Existing strict old 16,984 HOLD and alt 16,120 PASS, and prior actual 16KiB guarded host results, remain unchanged.

Only anonymous supplied noncryptographic numerical byte values. No actual files, networking, authentication, streaming state, devices or kernel state.
