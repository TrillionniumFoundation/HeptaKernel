# Post-V10 ordinary scheduler copied-value ledger
 
The V1–V10 ledger is unchanged. This small extension indexes 17 further
copied-value tranches, not a new whole-suite replay. The manual target
map identifies source symbols and partial numeric projection scopes.
It does not establish a count of replaced kernel functions or a coverage
percentage.
 
Post-V10 receipt sum 124,980 rows = 113,408 C-defined comparison rows +
11,572 refusal rows counted within individual comparison sums. There
are also boundary controls counted separately by receipts. These are
not unique cases. In particular PSI V2 repeats the exact 4,856-row V1
corpus to establish canonical shared-provider reconciliation across
#434, #439, and #442; no new unique original sample is claimed there.
Other repeated projections may also overlap.
 
Seven actual typed-import tranche rows, three typed scalar/extraction
rows and seven copied ABI rows; imported providers from other PRs remain
canonical source identities, not new independent implementations. V1–V10
previous receipt sum 1,038,592 remains a separate historical count.
Actual original kernel replacements and live scheduler calls are both
zero. No deployment or default path was switched.
 
The deterministic ledger checks the frozen 17 source and receipt hashes
and V1 repeated transcript parity. All 34 corresponding source/receipt
Git blobs were read at exact previous remote head
`2ac55d965a5e90e995f24e7dea9084f97a73efbf` and matched. This is an
identity audit, not a new cold run; original per-tranche C/HIA replay
and fixture evidence remains in the individual receipts.
 
```
python3 tools/audit_native_linux_sched_function_coverage.py --check
python3 tools/audit_native_linux_sched_post_v10_coverage.py --check
```
