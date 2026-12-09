# Native close_range host qualification

The source implementation and tests are committed at
`dce17708f58ecf78f37879816b045d3f7e7d7cff`. The final source-bound campaign passes
11,075 complete-state comparisons, 17 protected-memory calls, 336 actual Linux
syscalls and 11 compiled incorrect-HIA controls. Object, shared-library and
loaded native text were compared byte-for-byte.

- `receipt.json` records the command, input implementation, artifact hashes,
  actual host kernel, exact counts, limitations and pinned upstream source IDs.
- `native-report.json.gz` is the complete unmodified final report, including all
  Linux observations, frozen source inputs and per-control outputs.
- `native-originals.tar.xz` retains original native objects/libraries, compiled
  incorrect source variants, the report and exact principal source/test inputs.
- `upstream/fs-file.c` and `upstream/close_range.h` are exact Linux source blobs
  from pinned commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Their Git blob
  IDs are recomputed, not merely copied from a URL.

Supported flags are 0 and 4 (CLOEXEC). Valid UNSHARE flags 2/6 produce a documented
native `-EOPNOTSUPP`; unknown bits or inverted ranges produce `-EINVAL` first.
The Linux execution campaign compares supported/invalid flag cases and does not
hide the unsupported ownership operation. Finite FD/OFD generation exhaustion
is a bounded internal `-EOVERFLOW` refusal with no state mutation.

This campaign executes ordinary host Linux and compiled HIA in user space.
Pinned Linux 7.3.4 source inspection is distinct from pinned-kernel execution.
No actual CPL3 guest, shared process table, exec-after-CLOEXEC or full Linux
acceptance is claimed here. Whole-target acceptance remains `HOLD`.
