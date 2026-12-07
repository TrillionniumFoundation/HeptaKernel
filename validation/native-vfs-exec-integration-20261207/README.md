# Canonical duplication and native raw exec integration review

This checkpoint publishes two separately executed native HIA slices under one
self-consistent main Makefile. The canonical F_DUPFD/F_DUPFD_CLOEXEC campaign
uses its own basic raw-capture and existing file-exec profiles. The raw
SYSCALL/file-exec campaign uses the previously published F_SETFD/scalar and
lifecycle owners. The two new profiles were not combined into one running
kernel, and no full Linux gate or complete syscall obligation is promoted.

## Qualified component evidence

| Component | Original execution and evidence |
| --- | --- |
| Canonical duplication | 103590 differential cases, 24 native lifecycle steps, 30 protected calls, 16 compiled controls and 1600 raw Linux allocation comparisons; 14 actual guests, of which four are positive and ten are controls |
| Independent duplication review | 48 total native calls: 42 ordinary and six protected; hand-built mixed-OFD graphs and exact publication bytes, without campaign model imports |
| Raw exec constructor | 616 native cases, 601 original-constructor comparisons, 1232 protected boundary calls, three inaccessible-shape calls and seven compiled controls |
| Raw exec and reexec | 20 positive and eight fault-control guests; 1292 positive captures, 1272 returns, 20 terminal exits, 44 publications and 44 distinct user entry snapshots |

The complete reports and original archives are in
`../native-vfs-dupfd-syscalls-20261207/` and
`../native-raw-file-exec-20261207/`. Their failed development attempts and
documentation correction remain explicit. Development repeats add no
qualification credit.

## Independent archive and record readback

`review.py` imports no campaign code, does not compile a target, and does not
execute a VM. It reads every original archive payload, verifies its length
and SHA-256 against the retained manifest, and binds the original reports to
their custody records. It reads 1315 duplication payloads and 1208 raw-exec
payloads, plus the two manifests.

It independently decodes all 28 raw guest byte streams and compares every
original capture with the post-operation capture. It reconstructs the named
saved-register view and selected 160-byte return frame from the actual bytes,
checks the complete selected-word mapping, validates the actual GS-base and
stack-context observations, and distinguishes repeated user snapshot reads
from distinct publication generations. Each control changes one selected
word at its declared successful publication; the exact reported user fault
must follow. This record review is additional scrutiny of existing runs,
not another 28 VM executions.

The positive streams contain 456 scalar calls and 148 lifecycle calls. Control
streams separately contain 332 captures/returns, 14 publications, eight
deliberately changed frame words and six distinct user entry snapshots.
The 694 positive and 84 control snapshot reads are not entry counts.

At the integration point, `--check-live` also rereads all 30/125/140 duplication
host/basic/exec inputs and all 10/154 constructor/raw-exec inputs. It checks
the complete inherited duplication helper payloads, the three declared
publisher adaptations, and the three renamed constructor helpers.
`review.json` is the original successful readback receipt.

## Main Make and CI

Both actual component campaigns used main Make SHA-256
`12324c5f1c580c0bcfa9674b6c40464def38cb0591cd396636ad7ac5ae675490`.
`make-expansion.txt` and `make-expansion.json` retain a subsequent five-target
main Make dry run; it contributes zero native calls or VM runs.

The dependency review found one missing workflow trigger:
`src/x86_user_return_frame.hepta`, the original constructor used by the new
host comparison. `ci-correction.json` records its exact addition to both
push and pull-request filters, including the original workflow bytes retained
inside the raw-exec archive. No executed source, test, command or Makefile
changed. The corrected raw-exec workflow covers all 155 unique repository
inputs with 159 trigger paths; the duplication workflow covers all 141 unique
inputs with 145 trigger paths. The archived execution-time workflow hash is
historical and is not replaced with the corrected hash.

For archive-only reproduction:

```sh
python3 validation/native-vfs-exec-integration-20261207/review.py
```

`--check-live` additionally requires the original external toolchain paths
and exact integration files. Later changes to those files do not invalidate
the retained archive-only receipt, and should not be silently substituted for
the historical execution inputs.

Full Linux acceptance remains **HOLD**. The single-owner limits, remaining
assembly transport/loader coordination, general process/VM behavior and
separate profile boundaries remain documented in the component reports.
