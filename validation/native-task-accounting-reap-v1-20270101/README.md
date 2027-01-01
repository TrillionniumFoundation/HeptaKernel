# Native accounting/reap qualification — 2027-01-01

The final **r2** campaign executes the complete six-object HIA composition,
including all thirteen original/new exports, twenty typed ABI records and
seven declared external relocations. It observes **292 actual HIA entry
calls**: 272 correct ordinary calls, eight calls through separately compiled
full-width-error providers and twelve inaccessible-page shape refusals.
The fixed stack policy remains unchanged: the maximum requirement is
49,888 of 65,536 bytes. The production graph requires 49,744 bytes.

Each ordinary call retains all bytes of the request, live owner/ledger and
workspace, their complete leading/trailing canaries, returned u64 value and
actual allocation addresses. Five retained flows contain eighteen calls and
twenty-six uses of existing root allocations. They check consume-once
behavior, stale/fresh requests, revision overflow and reuse after private
provider refusal.

The initial r1 campaign remains separately preserved with its 292 calls.
The final r2 rechecks physical source paths, all complete ABI fields and the
compiler identity associated with each object. Its source/HIA behavior and
linked-library bytes are identical to r1. Counts from r1 are not added to
the final campaign result.

## Complete originals

- [Qualification summary](qualification.json)
- [Original native r1 and r2 files](original-native-r1-r2.tar.xz)
- [Every archived file and its original path, bytes, mode and SHA-256](archive-manifest.json)
- [Complete archive byte/mode readback](archive-readback.json)
- [Portable archive reader](verify_archive.py)

Run `python3 -I -S -B verify_archive.py` from this directory to check every
archived file without extraction, compilation, native loading or target calls.

The archive retains both campaigns' complete 208-file source closure per
graph, HIA compile inputs and stdout/stderr, all six objects in each of the
three graphs, admitted/link inputs, final native libraries, stack results,
raw journals, protected-child results and controller stdout/stderr.
It also retains the Core compiler and the complete admitted disjoint
compiler quartet, candidate sources and original qualification report.
Final delivery sources are included separately.

The r2 fresh-process replay and six saved-observation controls complete
without new target calls, library loads, HIA compilation or guest execution.
Static stack decoding uses the recorded objdump. Controls reject a
truncated high status, a changed public result, changed retained address,
missing return, changed call count and changed object hash.

The reports retain their original absolute source, tool and output
identities. On the original desktop the final report is
/home/qian-qi/heptakernel-fdf862-reap-r2/report.json. The archived manifest
provides the exact mapping for byte-preserving restoration. Fresh
reproduction at other paths uses the CLI in the
[component documentation](../../docs/native-task-accounting-reap-v1.md).

This evidence qualifies serialized resident-buffer composition. Actual
current-task authority, faultable usercopy and default guest/syscall
integration keep their separate acceptance requirements.

The published Python harnesses retain the same AST as their archived qualification inputs; final-line formatting was normalized during integration.
