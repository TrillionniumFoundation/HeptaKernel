# Native task-pair image planning, 2026-12-22

The final planner qualification completed **2,589 actual native calls**:
787 accepted plans and 1,802 refusals preserving all complete roots. Its
original closed-object admission, loaded text and ABI checks passed. The
unchanged ordinary stack policy requires **23,968 / 65,536 bytes**. Strict
saved verification checks the ordered original input matrix and complete
observations, with seven separate saved-data mutation controls.

The subject source is `src/task_pair_image_plan_v1.hepta`, SHA-256
`ff5a87bb9e68277e2d7ab601387c4fdf83ec495b8829031b40ec252d3b649ade`.
The object SHA-256 is
`59c213ed21747c77b49539b7ce32f249643e437a1d96c50a2eff90a361da338a`.
This component produces an ordinary-buffer page schedule. Physical ownership
handoff, live grants, scratch authority and default-runtime activation remain
separate integration requirements.

## Complete original evidence in a lossless input codec

`raw-evidence.input-codec.tar.xz` retains every original member of the
37,111,092-byte evidence capsule: **3,284 distinct payloads, 3,319 original path
bindings and 79,563,989 uncompressed payload bytes**. This includes the original
native report, complete per-call journals and guarded before/after buffers,
object/shared/loaded bytes, original helpers and compiler inputs, strict saved
verification, and retained earlier diagnostic or failed histories. Records
from earlier source versions retain their own identities and are not added to
the final R3 call count.

The independent fixture specifies its randomized input bytes using explicit
seeds. The codec replaces a payload with an input recipe **only after comparing
every original byte with the complete generated guarded input**. It never calls
the expected-output function. Unmatched data, including every unexpected
observed byte, remains an ordinary payload. All original reports, journals,
manifests, hashes and file modes remain unchanged. Each decoded input must
match its original recorded size and SHA-256.

The packed archive is **773,804 bytes**, SHA-256
`3ccb6cdb7da787701a5217fa3a294b14a78b5d58b5b6899958da4b9809d6378d`.
Packing and a second process both decoded and compared every member against
the complete original archive. This encoding and its readback add **zero
compiler calls, native calls or guest boots**. `codec-receipt.json` records
the comparison; `separate-readback.json` records the second process. The
unchanged `native-summary.json` identifies the original archive representation
whose members were compared, rather than the compressed representation here.

## Reproduce the complete byte readback

Run from the repository root with a private temporary directory:

```sh
install -d -m 700 build/image-plan-codec-tmp
TMPDIR="$PWD/build/image-plan-codec-tmp" python3 -I -S -B \
  tools/pack_task_pair_image_plan_evidence.py verify \
  --archive validation/native-task-pair-image-plan-v1-20261222/raw-evidence.input-codec.tar.xz \
  --directory build/image-plan-original-members
```

The output directory must be new. It contains the exact original `payload/`
members and both original manifests. The decoder writes only within that new
directory; it does not materialize the recorded absolute paths. A strict
replay of the unchanged native report additionally needs its recorded source,
tool and artifact paths restored from `original-paths.json`. The source
documentation gives the fresh-qualification and strict-replay commands.

`independent-review.json` records the separate source/model/native-evidence
review. `strict-saved-report.json` is the original strict saved result.
`source-delivery-manifest.json` binds the seven delivered implementation,
contract, model, verifier and documentation files.

Full Linux acceptance remains **HOLD**.
