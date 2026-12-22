# Complete default transport checks for the current owned-getcwd image

The explicit 102-object image adds an owned getcwd caller to the existing
callback-dispatch runtime. Its additional qualification must retain every
default transport check, the first-entry fault proof and the callback return
proof. `tools/check_disk_init_getcwd_owned_current_transport.py` supplies this
separate validation stage.

## Binding coverage

The source author pins the complete original runtime builder at commit
`b3f7cc21ade77ce84e8ae1aa5de0d2463bf5fd19`, then extracts all 29 image-binding
assertions from its verifier. The reviewed update from commit
`4b40312efd58f929966d4296e5b6e0373e50406c` adds only the 40-byte source-tracking
entry for `tools/runtime_build_processes.py`; the verifier and all three derived
function bodies are byte-for-byte unchanged. The additional checker invokes 26
functions unchanged. Three bridge-sensitive functions are derived byte for byte:

| Function | Explicit change |
| --- | --- |
| `call_binding` | Its private 25-entry call map points `bridge` at `native_disk_init_getcwd_owned_frame`. The function body is unchanged. |
| `callback_observe_binding` | The returned next-export label names the owned bridge. All saved-register, full-width argument and status-guard predicates are unchanged. |
| `anonymous_binding` | The returned frame-export label names the owned bridge. Context contents, frame arguments and coordinator checks are unchanged. |

The author checks each complete inverse transformation. The original module's
call map, exports and globals are never patched. A source change anywhere in
the pinned builder requires a new reviewed derivation.

The checker recomputes the original physical binding, all 29 transports, the
boot stack, the first-entry fault stack, the current syscall stack and the
additional callback-dispatch stack. The callback checker is separately derived
from its fixed predecessor by selecting the explicit owned-current syscall
prior and a new result schema. Its restore, caller debt, return-address cost,
capacity multiple of three and 4,096-byte reserve remain intact.

## Commands

Run this stage on a completed fresh current-image build whose source tree and
compiler/artifact records are still available:

```sh
python3 -I -S -B tools/check_disk_init_getcwd_owned_current_transport.py \
  --image-report /path/fresh-owned-getcwd-build/image/link-report.json \
  --output /path/new-current-transport-proof

python3 -I -S -B tools/check_disk_init_getcwd_owned_current_transport.py \
  --verify-only /path/new-current-transport-proof/report.json
```

The command always executes the complete current-image verifier before the
additional proof. The additional proof alone is not a substitute for the
original 101-object owner and the 102-object linked-image verification.
The pinned builder is the published exact-byte parser revision; an older
canonical source tree must remain available for its own earlier reports.

## Source and saved-record integrity

Before proving anything, the command merges the image's entire source manifest
with every additional proof source. Names must be canonical paths under the
same repository. A shared name must have the identical receipt. Every merged
source and the complete image report are captured in `inputs/`, checked against
their original receipts, and reread after the proof. This includes dependencies
that belong only to the image verifier, such as the provider-selection and
guest-observation support modules.

Saved verification checks the exact snapshot inventory, current source bytes,
original image report, complete current-image verifier and recomputed proof.
It rejects duplicate JSON fields, unsupported boolean/integer substitutions,
copied output locations and changes during verification. Failure retains a
`FAIL` report and its existing snapshots.

## Execution scope

These commands perform static analysis and may invoke host `objdump`. They
execute no compiler, linker, native kernel or guest. The report records those
counts as exact integer zero. The repository default, mixed-profile gate,
ordinary user return, nested entry and IRQ-stack qualification remain false;
whole-Linux acceptance remains `HOLD`.

Offline regressions use real assembled ELF32/ELF64 call fixtures and pure source
or report controls. They do not execute those fixtures. Actual current-image
guest results and the complete fresh-build transport result are recorded by
their separate evidence campaigns.
