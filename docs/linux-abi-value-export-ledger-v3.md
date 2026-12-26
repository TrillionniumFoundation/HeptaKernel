# Copied ABI value export identity delta v3

Read-only physical verification extends the v2 ledger (119 independently qualified,
116 jointly linked) without changing any source implementation or historical evidence.
The retained v17-light pair has 36 exact objects and 119 exports. Three prior
standalone exports have retained actual joint replay receipts, independently
recomputed with only the provider fingerprint normalization. Two reordered passes
read both joint object sets, and three standalone scopes' separate pass1/pass2
cold pairs. Actual symbol tables and input bytes are inspected, not inferred from
filenames.

Three new independent exports are now enumerated by exact source signature:
MIPS64 compat rlimit reverse (no imported symbol); SPARC64 compat statfs64
(exact existing s390x value export import); SPARC64 compat statfs32 (exact existing
compat32 export import). The latter two retain the original objects' fingerprints,
one allowed unresolved object symbol each, and final standalone providers with
no unresolved symbols/dependencies. Their prior provider exports are not counted
again. The two further SPARC64 raw byte target reuses add zero exports.

The census now contains 122 independent exports, 119 current jointly linked,
and historical full dynamic replay of 79. This ledger does not run the original
C/HIA dynamic suites again. The 122-export joint replay and current full dynamic
qualification remain HOLD. The actual standalone receipts and old v17-light
qualification remain unchanged. These are copied numerical/layout values only;
no actual kernel API invocation, resource operation, or default dispatch change.

Run the command in `tools/verify_linux_abi_value_export_ledger_v3.py --help`
with the retained v14/v16/v17 cold object directories and the six specified
standalone build directories. The local test uses the retained sibling qualification
directories to check both orders and actual wrong-provider, wrong-wrapper,
and missing-scope rejection.
