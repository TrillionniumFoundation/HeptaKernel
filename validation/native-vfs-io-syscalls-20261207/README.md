# Native canonical read/write evidence

The original final main Make execution is retained in `originals.tar.xz` with
its exact nine integration inputs. `custody.json` binds the source, object,
executing shared object, reports, archive and manifest. The archive contains
787 payloads and `MANIFEST.json`; development executions and the initial
independent review fixture mistake are retained without extra qualification
credit.

`host-report.json` records 3514 complete-state/user reference cases, actual
per-oracle invocation counts, 25 native lifecycle calls, 27 protected calls,
15 compiled semantic controls and 432 actual raw Linux I/O comparisons. The
2448 independent-model checks overlap the reference cases. The separate
`independent-review.py` and result record 30 manually constructed native calls
(23 ordinary, seven protected) with no imported campaign oracle.

`guest-report.json` records ten VM executions: two positive and eight controls.
The positive runs contain 154 raw captures/returns and 60 new I/O calls. The
complete saved registers, user page and canonical state are retained for every
positive and controlled I/O call. This is the 8992-byte state profile only.

`root-readback.py` uses only the Python standard library. It checks every
archive payload, object-to-shared text, 165 object-to-ELF64-to-Multiboot bindings
across five images, ten raw streams and 176 I/O observations, original helper
bodies, exact assembly-fixture derivation and complete CI trigger coverage.
It does not run a compiler, target code or VM. Reproduce the portable archive
readback with:

```sh
python3 validation/native-vfs-io-syscalls-20261207/root-readback.py \
  --output /tmp/io-root-readback.json
```

The published result also used `--check-live` and an explicit snapshot of the
qualified Makefile. This allows the next independent openat final campaign to
use an extended working Makefile while this commit publishes the exact earlier
IO Makefile. Both original bytes and hash remain in the archive; no unqualified
include is added to this release. Live input checking additionally requires
the recorded external compiler path or an equivalent reconstructed workspace.

The independent review's initial expected bytes for `UVWXYZ` at cursor 1 were
incorrectly written as `WXY` and `W`; the corrected values are `VWX` and `V`.
The failed script, stdout, stderr and receipt remain under
`development-independent-review/`. No production bytes changed. The final
review report and script are also inside the archive.

The qualification requires a fixed, resident 4096-byte user window, disjoint
views and exclusive state ownership. Executable pins, arbitrary user faults,
general ssize_t, concurrent mutation and full Linux acceptance remain open.
Remote CI status is not inferred from the local campaign.
