# Ordinary scheduler copied-value target evidence ledger (V1–V10)
 
This index reconciles the verified 61 test tranches, original Linux source target
names at pin `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, and 47 ordinary
native HIA candidate source modules (48 exported ABI entry points). It records
125 distinct original source symbol references; these include functions, macros
and lookup tables. They are **not** 125 replaced functions or a coverage
percentage. Each reference is limited by its row's projection tag and receipt
scope. The target map is a manually reviewed index, not automatic semantic
equivalence or source extraction.
 
- 48 tranche rows record a direct native candidate source hash (rows overlap).
- 23 tranche rows record actual linked copied-value provider modules; one
  additional row records serial reuse of the same candidate. The copied
  orchestrations may be test-host driven; linking is not production integration.
- 1,038,592 is the sum of comparison-case counts across receipts, including
  overlapping inputs, bounded invalid/refusal cases and different projections;
  it is not a unique Linux sample count.
- Live scheduler calls and original kernel function replacements on this
  candidate branch are both zero. No default scheduler, task state or production
  switch is changed.
 
The deterministic ledger checks source hashes against the candidate files,
object-hash format, receipt identity against the existing exact source cold
replay records, a one-to-one roster-to-map join and total counts. It does not
replace the actual cold replay entry point. An optional retained-source root
checks token presence in the original files (not semantic or declaration
coverage). The underlying source-lock and native test scripts perform the
actual source extraction, comparisons, guards and mutations.
 
```
python3 tools/audit_native_linux_sched_function_coverage.py --check
# Also check names against locally retained upstream source files:
python3 tools/audit_native_linux_sched_function_coverage.py --check --originals /path/to/retained-originals
```
