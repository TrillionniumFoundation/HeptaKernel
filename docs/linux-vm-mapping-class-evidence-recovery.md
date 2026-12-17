# Mapping-class compiler evidence and exact report recovery

The original scalar compiler batch completed four calls: two for
`native_linux_is_data_mapping` and two for `native_linux_is_exec_mapping`.
The original observer printed its complete compact JSON report to a persistent
stdout file. Its temporary output directory later disappeared during an
executor reset, before the original object files and full independent-review
output had been exported.

## Preserved original data

The [surviving-evidence package](../validation/linux-vm-mapping-class-compile-8180/surviving-evidence-01/ready-tree.json)
retains the unmodified 100,204-byte stdout, the original empty stderr, all
40 source inputs and all 26 original compiler files. That package's historical
recovery record describes what was available when it was sealed.

The stdout has Git identity `9aff9e208a7662cf2330ca676e4df12f3fe26f90` and
SHA256 `a2d6c025322f7673c707d35eadf01a2796a633ae70e044d1165db498423f5569`.
Its recorded process results and object identities remain actual observations
of the original batch. A recorded object identity alone does not supply its
missing bytes.

## Exact report representation recovered

The original observer's `write_receipt` function formatted the same report
using Python `json.dumps(report, indent=2, sort_keys=True)` plus one final LF.
Applying that exact representation to the retained original stdout data
recovered a file matching all three identities observed before the reset:

| Property | Exact recovered value |
| --- | --- |
| Bytes | 117,340 |
| Git blob | `3a2d1a1e432743152490ca877cf2875b866d219c` |
| SHA256 | `d6efe79295c33d5aca3a904de5b77409abfef2aa465d6d7c6025e8cec6bd8556` |

The [recovered original report](../validation/linux-vm-mapping-class-compile-8180/report-recovery-01/recovered-original-report.json)
and [recovery receipt](../validation/linux-vm-mapping-class-compile-8180/report-recovery-01/recovery.json)
are appended separately. Python retained every integer value exactly. The
restorer required the prior full-file identities before writing any recovered
report; it did not recompute or edit result fields. The original stdout
remains unchanged. This is recovery from another original representation,
not a claim that the temporary file itself survived.

The recovery ran no compiler, observer, HIA model, linker or emitted code.
The earlier surviving-evidence record is retained as historical evidence and
is not rewritten to conceal the intermediate gap.

## Remaining qualification

The two original 1,384-byte scalar objects, their complete 82-artifact output
set and the earlier independent-review output remain unavailable. The exact
report is now recoverable, but those missing bytes have not been inferred
from a hash or replaced by another compile run.

The separate accounting objects use HIALVW01, whereas these mapping
classifiers use HIALNK01 with zero effects. The original views graph profile
has not been broadened or relabeled to admit the scalar objects. No live VMA,
machine-semantic, stack or runtime qualification is added by this recovery.
