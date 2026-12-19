# Domain VM-state compile-only qualification

Status: current/stage source frame refactor pending a fresh complete compile-only result. The earlier init failure in run 49468801983 remains retained: C = 20,488 required 65,584 bytes under the unchanged 65,536-byte policy. The init shape fix and complete init call closure are preserved by this later revision. Parent-reported complete transition bounds still failed at prepare C = 23,704 / required 75,232 and validate C = 24,632 / required 78,016. This source refactor has no new compiler, stack, native or subject result.

The [compile-only workflow](../.github/workflows/native-default-task-domain-vm-state-compile.yml) qualifies the complete ordinary VM-state graph at one exact repository HEAD. It retains the original released producers and native gate. The new subject library is never loaded or called. Its configuration, current-state and candidate-stage semantics are defined in [the component contract](native-default-task-domain-vm-state.md).

## Narrow trigger and original producers

The only push prefix is `codex/hia-task-domain-vm-state-compile-*`. The job repeats that branch condition for workflow dispatch. There is no main or pull-request trigger. Cancellation remains disabled and the job budget remains 45 minutes.

Core stays pinned to f33d8da316de8fdf27b504371f1a5310997ff548 and kernel to 565ee9bb13c06e6aaf748611747617379b76c4c2. Both checkouts stay in the existing ignored `.toolchain/` directory. The checkout action remains d23441a48e516b6c34aea4fa41551a30e30af803 with persisted credentials disabled. No new broad ignore or credential lookup is added.

All five unchanged released producers are reproduced in their original order: Core, kernel, linked views, subviews, disjoint. Their original generation identities, empty-PATH rebuilds, locks, source inputs, executable identities and qualification reports are reread. The producer command list and qualification block are retained from the predecessor workflow. There is no candidate compiler, capacity change, new privileged profile, or guessed lock.

The original compiler qualification and native gate retain their existing loaders. The zero-subject claim is restricted to the VM-state graph and its original paging/owner references. It is not a claim of zero CDLL usage across the whole job.

## Independent reference and complete graph

The [strict builder](../tests/default_task_domain_vm_state_build_support.py) first invokes the unchanged strict paging builder as an independent reference. That reference invokes the unchanged strict owner builder. The new builder then separately double-compiles its caller and the two complete original provider sources.

| Layer | Empty-PATH subject-object compiler executions | Original gate calls | Graph |
| --- | ---: | ---: | --- |
| Original owner reference | 2 | 1 | 1 object / 3 records / 0 relocations |
| Original paging reference with its complete owner object | 4 | 1 | 2 objects / 6 records / 1 relocation |
| New state graph with both complete providers | 6 | 1 | 3 objects / 11 records / 4 relocations |
| Complete builder | 12 | 3 | All three strict admissions retained |

These counts describe a successful builder path. Failed work preserves actual partial reports and does not manufacture a complete receipt.

Each provider object in the new graph must byte-equal its corresponding object from the independent paging reference. The reference owner object remains bound by its own original one-object report. All provider exports remain: two from paging and three from owner, plus the new caller's three exports.

The new caller has one paging-check and two owner-check relocation sites. The whole original paging object retains its one owner-check relocation. The binder verifies exact target multiplicities, not just a set of target names.

Complete source and ABI identities are fixed, while emitted object hashes come from the actual same-source reference. No unobserved object hash is invented.

## Complete source, metadata and text

The builder checks the entire new source and ABI, both original providers, and the full original VM source. The original twelve exact-renamed helper bodies and two explicitly transformed complete bodies remain fully reconstructed. Twenty new-origin function bodies are independently hashed, giving 34 complete functions. The earlier init helper and its complete local call closure remain unchanged.

A new text-only source-binding guard reconstructs all 49,800 bytes of the fixed predecessor source, whose SHA256 is 13b1d5eb9032bfa6da5333da353cb043e0e17d66fd6d3e4ac8783401576e031e. It uses the 28 byte-identical retained functions and the complete three changed/two removed predecessor bodies carried in the pinned ABI. It then derives all six changed/added candidate bodies directly from exact old blocks and the explicit small control-flow wrappers, reconstructs the entire new source and compares it byte for byte. Nine original instruction fragments, every original init-local function, all inherited helpers, owner-call arguments, loan-end order and full-u64 refusal ordering are retained.

The strict builder's other ten complete functions are unchanged. Only two source/ABI pins, the new function totals, the source-binding guard invocation and its returned evidence change. Its ordinary subject library is still never loaded or called. The workflow checks and records the complete reconstruction and 28 preserved / 3 changed / 2 removed / 3 added counts. All original producer commands, qualification readback, object admission, static linking, complete text, eight full stack graphs, failure preservation and fixed budgets remain required.

The state transformation preserves every original generation, bank, count, free-page and history condition. The new config helpers preserve the complete 24,704-byte image exclusion, including its 128-byte receipt. These source facts do not prove actual physical identity.

The new graph uses the original ordinary contract and capacity-24 gate. Its records are distributed 5/3/3. Raw metadata retains the original magic, exact records, PROGBITS type, flags zero and alignment eight. Final metadata must equal the original sections concatenated in explicit caller, paging, owner order: 1,632 + 992 + 992 = 3,616 bytes. Missing, extra, duplicated or padded metadata is rejected.

All three complete text ranges must be nonoverlapping. The binder reconstructs every direct-call displacement from the original relocation and actual final symbol, compares every text byte, and checks all eight symbol extents. No other relocation or unresolved symbol is admitted. The owner has no external relocations, so its complete linked text hash remains the original text hash.

Gate inputs use the unchanged sealed-object helper and exact seals value 15. The entire 256-byte answer, three-object order, unused answer tail, and 65,536-byte gate workspace are saved and reread.

The new graph is linked with the original undefined-symbol rejection, symbolic binding and nonexecutable-stack settings. The linked library is read as a file. No CDLL, function pointer, or callable export is created for it. Both original reference builders retain the same subject-static boundary.

The report calls linked text linked text. It never substitutes it for loaded-text observations or claims ctypes results, ordinary behavior, physical access, privileged completion, or guests.

## Fixed complete-export stack proof

The unchanged stack decoder and Analyzer measure all eight complete export graphs in the actual final library. Library and decoder identities are reread. Every return-capable export includes its transitive frames and one real return slot:

`required = 3 * (8 + complete native export transitive bound) + 4096`.

Every result must fit the original 65,536-byte standalone allocation. No bound is inherited from an old object, estimated from source size, or made to pass by changing the multiplier, reserve or capacity. The original paging and owner references retain their own complete stack qualification.

Partial per-export reports are written before rejecting a failing bound, retaining its critical chain. Future full-image proofs still require boot65,536, fault16,384, syscall262,144 and IRQ262,144 under the same policy. Actual outer frames, hardware-entry debt, current-task and physical root bindings remain independent obligations.

## Same-HEAD and complete-output custody

Preflight requires HEAD == GITHUB_SHA and an empty tracked/untracked source status. It snapshots the full dynamic component source closure plus eight explicit CI inputs: workflow, compile document, existing ignore file, and the five original producer scripts.

Final qualification compares every source against its snapshot and exact Git blob at that same HEAD. It rereads upstream producer identities, compiler/tool identities, all command stdout/stderr, reference provider objects, native-gate bytes, complete text/metadata and all stack results.

The top graph stays 3/11/4/cap24. Reference graphs retain their actual 2/6/1 and 1/3/0 identities; their counts are not incremented to match the top layer.

Every file under all five producer outputs and every component/reference output is inventoried and reread. This includes original compiler generations, all source snapshots, both object compiles, reference and subject ELF files, gate inputs/output/workspace, command logs and failure reports. Uploads retain complete directories, not only report JSON.

## Receipt and qualification limits

Only complete same-HEAD success emits schema `heptakernel.default-task-domain-vm-state-compile-ci.v1` with status `COMPILED`. Printed delimiters are:

- `HEPTAKERNEL_DEFAULT_TASK_DOMAIN_VM_STATE_COMPILE_RECEIPT_BEGIN`
- `HEPTAKERNEL_DEFAULT_TASK_DOMAIN_VM_STATE_COMPILE_RECEIPT_END`

The receipt contains the five producer reports, both reference gates and the new gate, actual whole-object identities, complete metadata/text binding, all eight measured stack bounds, and full source/output inventories.

New subject, original provider, physical-page, privileged and guest counts remain zero in this compile-only job. No new deliberate fault, protected-memory, invalid-pointer or modified-subject-machine-code execution is included. Those zero subject counts do not erase actual producer or gate executions.

A successful stage check does not authorize commit, validate a requested delta, prove physical-zero completion, or prove the hardware current root. Current and candidate remain alternative representations of one domain. Default VM/usercopy compatibility and full runtime qualification remain false.

An always-running preservation step keeps all existing partial outputs and source status after a producer, compile, gate, link, stack or reread failure. It labels these files `PRESERVED`, not `COMPILED`, and does not infer unknown completed work from incomplete artifacts.

At authoring time the new builder and workflow are unexecuted. Ordinary host semantics and actual two-task runtime integration remain separate future gates.
