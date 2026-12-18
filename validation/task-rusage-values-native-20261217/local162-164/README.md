# Ordinary resource-value native evidence: local builds 162 and 164

This evidence records one freshly built HIA resource-value object and 142 ordinary
calls to its three exports. The original build and host reports remain unchanged.
The independent audit reads the original files and evaluates the retained input
and output bytes; it starts no compiler, native library, subprocess or new campaign.

## Observed result

| Evidence | Recorded result |
| --- | --- |
| Native build and original verify | Both exited 0; isolated process groups confirmed absent |
| Complete graph | 1 object, 3 ABI records, 0 external relocations, 3 exports |
| ABI metadata | 992 bytes, ordinary contract 1 |
| Complete text | Object and shared library match over all 15,554 text bytes |
| Recorded standalone stack bound | Maximum 17,248 bytes; fixed capacity 65,536 |
| Host and separate saved verification | Both exited 0; isolated process groups confirmed absent |
| Attempts / returns / raw records / verified | 142 / 142 / 142 / 142 |
| Operations | 41 normalization, 52 merge, 49 snapshot |
| Outcomes | 110 success and 32 ordinary record refusals |
| Original journals | 568 exact ATTEMPT, RETURN, RAW, VERIFIED rows |
| Owned allocations | 286 disjoint allocations, 64 guard bytes per side |
| Root uses and repeated uses | 336 total uses; 50 uses after the first use |
| Histories | 5 chained histories with unchanged addresses and no reset |
| Entry source checks | 284 recorded before/after checks |

The original build took 3.751511492 seconds, its verify stage 1.133876277 seconds,
and its outer run 6.645210487 seconds. The host took 144.745806459 seconds, the
separate saved check 1.927801758 seconds, and the outer host run 148.861811701 seconds.
These are observations of these two completed local executions.

The build report records one completed component source pair and two completed
component compiler invocations. It also records native prelink-gate and shared
library activity. Its total compiler-invocation field is null and remains null;
the two component compilations are not relabeled as the total tool activity.
The build performed zero subject entries. The saved stage used the original
host report and performed no additional subject calls.

## Independent audit and retained originals

The independent audit checks 454 original files, including the complete 223-file
available source root, its 10 overlays, the actual 73 component input files in
current/native/host copies, 8 original compiler files, the 27 compiler-report
source inputs, Python and host-tool byte identities, original plans and terminal
receipts, all native artifacts and all host records.

It independently reads the ELF section/symbol tables and the complete metadata,
checks the whole object/shared text and all export addresses, and checks the
recorded stack arithmetic and exact reported opcode sites. It does not rerun the
instruction stack analyzer or claim a new divide-exception proof.

For all 142 retained entries, a separate standard-library implementation checks
normalization, modulo-64 merge and signed nanosecond projection directly from the
original input bytes. It compares complete guarded allocations, full u64 return
codes, the four-phase journals, counters and final retained roots. Reuse follows
the previous actual after-bytes. No project oracle or project verifier is imported
or rerun, and no random campaign is regenerated.

The original after-build and after-verify archives contain 89 files each and are
byte-for-byte identical. The original after-host and after-saved archives contain
81 files each and are also byte-for-byte identical. Every member was reread and
compared against its original path and hash. The full archives are retained inside
the publication's original-evidence archive with their bytes unchanged.

The two new outer archives collect exact file payloads, with a separate member
manifest recording each original absolute path, mode and complete byte identity.
Their archive headers are normalized for storage. Report contents and embedded
absolute paths are not rebased or rewritten. The runtime-byte archive retains
the fingerprinted Python executable and six host tools; it is a byte snapshot,
not a claim to package every shared-library or operating-system dependency.

The build preparation's first failed preflight, corrected second preflight,
immutable plans, source and driver peer reports, launch receipts, terminal
receipts and original stdout/stderr/exit files remain available in the archive.
A plan's PREPARED status describes its frozen creation state; completed execution
status comes from the separately retained original execution report and tool receipt.

## Scope

These results qualify the supplied numeric resource-value component on ordinary,
fully backed owned buffers. They do not sample actual task accounting, select
RUSAGE sources, supply scheduler or task/group authority, perform a reap
transaction, route getrusage/wait4, copy to user memory or qualify fault behavior.
The source ABI's original qualification fields are preserved as source-era data;
the run-specific native qualification is recorded by these new evidence files.

The CPU adjustment and adjusted-resource composition source work is separate from
this one-object run. No older UNKNOWN execution or other CI run is replaced.
Full Linux acceptance remains HOLD.
