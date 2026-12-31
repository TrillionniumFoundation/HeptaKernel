# First completed native itimerspec64 validity campaign

The HIA implementation, original Linux C oracle, and audited saved replay all passed their first native execution. Frozen functional sources are those published by commit 3a3952c42d52f4951ee55044954bcc0ebe5cf7d3.

## Observed execution

| Stage | Actual result |
| --- | --- |
| HIA build | 13 modules, 39 compiler processes, 13 native prelinks |
| Native HIA | 7,704 attempts and 7,704 matching returns |
| Original Linux C | 7,566 attempts and 7,566 matching returns |
| C build | 2 actual compilations and 7 driver/helper processes |
| Ordinary part | 7,608 HIA calls and 7,562 C calls |
| Protected part | 96 HIA calls and 4 C calls, including 48 HIA calls on a physically read-only mapping and 48 raw-pointer refusal calls |
| Retained owner history | 12 calls, 11 state transitions, 10 caller-update segments |
| Wrong native implementations | 12 observed counterexamples |
| Saved replay | 39 allowed static decoder processes; zero new target calls, compilers, library loads, or guests |
| Saved-observation controls | All 132 rejected: 66 ordinary and 66 protected |

The HIA result remains a complete unsigned 64-bit word; the C oracle returns a genuine bool. The campaign preserves original field widths, rejects invalid lengths before loads, checks whole owners and guard bytes, observes unaligned HIA inputs, and distinguishes refused HIA calls from skipped C calls.

Captured outer durations were 12.701942408 seconds for HIA build, 66.752564787 seconds for acquisition, and 15.416580486 seconds for saved replay. These timings describe this validation campaign and are not a kernel performance comparison.

## Evidence

- [Observed result index](native-results.json) contains exact file byte counts, Git identities, SHA256 values, original modes, and observed counters.
- [HIA build report](hia-build-r1/report.json) and [compiler-attempt journal](hia-build-r1/compiler-attempts.jsonl).
- [Native campaign](native-run-r1/report.json), [original C build](native-run-r1/linux-reference/report.json), [ordinary](native-run-r1/ordinary/report.json), and [protected](native-run-r1/protected/observed/report.json) reports.
- [Protected process receipt](native-run-r1/protected/process.json).
- [Saved replay report](native-replay-r1/report.json) and [execution audit](native-replay-r1/execution-audit.jsonl).
- Complete outer requests, process receipts, stdout, and stderr are retained under requests/ and captures/.

The complete binary, snapshot, and journal capsule is published separately from this primary terminal-report commit. No prior qualification was repeated.

This component validates an already captured itimerspec64 value. Default runtime adoption remains false; full Linux acceptance remains HOLD.
