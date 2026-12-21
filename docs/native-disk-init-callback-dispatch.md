# Native callback result dispatch

`native_disk_init_callback_dispatch` owns the ordinary decisions after the existing frame bridge: terminal exit, fatal bridge refusal, or normal completion through the unchanged `native_disk_init_callback_finish` provider. The component uses the disjoint profile and six machine argument words: the frame pointer and length, runtime pointer and length, opaque frame-address scalar, and complete bridge result.

The standalone graph contains two original HIA objects, three ABI records and one external relative call. It is admitted by the unchanged capacity-24 gate. The builder first qualifies the original finish component independently and then shares that exact provider object with the dispatch graph; it does not reconstruct or edit the provider. Both the original provider source and its ABI specification are pinned in the dispatch contract.

## Result contract

The original architecture adapter compares the frame bridge result in EAX. Dispatch therefore classifies only the low 32 bridge-result bits. Error values that survive that classification retain all 64 original bits.

| Condition, in precedence order | Component result | Root or provider access |
|---|---|---|
| Bridge low32 equals 16 | Canonical full64 value 16 | None |
| Bridge low32 is any other nonzero value | Original full64 bridge result | None |
| Bridge low32 equals 0 | Call the original finish provider exactly once | Original argument pairs and scalar |
| That provider returns exactly full64 value 16 | Full64 unsigned representation of -71 | Provider effects preserved |
| Any other provider return | Original full64 provider result | Provider effects preserved |

The reserved provider result cannot masquerade as an exit action. The actual pinned finish provider returns only 0 or -22, so the collision refusal does not change its existing behavior. An arbitrary controlled provider returning a value such as `0xffffffff00000010` retains that entire diagnostic. A future architectural caller must compare dispatch's terminal action with full64 equality to 16; comparing only EAX would recreate the collision.

Terminal and bridge-error decisions precede all root shape checks and payload access. Incorrect lengths, inaccessible pointers, and null pointers can therefore be used as host witnesses for those bypass paths. On the normal path, the unchanged provider owns admission of the exact 160-byte frame and 512-byte runtime. Dispatch adds no redundant shape check and no preclear or rollback. The frame address remains an opaque scalar; this host component does not establish physical pointer provenance.

On admitted normal completion, the original provider preserves the entire frame and 480 runtime bytes. It publishes final phase 11, increments the completed-return counter modulo 2^64, copies all eight syscall-result bytes, and publishes the complete frame scalar. Host checks observe terminal state; they do not claim atomic fields or observation of the intermediate phase-13 store.

## Host qualification

The Python oracle independently classifies the original scalar and constructs complete expected byte images. Calls use seeded roots with guard bytes, boundary counters and full-width results. A separate C provider observer records every incoming argument and call count, supplies arbitrary full64 results, and can write a sentinel before returning. Those controlled calls test dispatch behavior and preservation of provider effects; they receive no original-provider execution credit.

The authored ordinary inventory is:

| Category | Native calls |
|---|---:|
| Original provider: four upper32 patterns by eight low32 bridge results | 32 |
| Original provider: four normal upper32 patterns, eight counters, six syscall results | 192 |
| Original provider: eleven malformed shapes by six bridge outcomes | 66 |
| Original provider: repeated calls on the same live roots | 5 |
| Controlled provider: 32 bridge results by twelve provider results | 384 |
| Controlled provider: eleven shapes, six bridge outcomes, three provider results | 198 |
| Correct compiled caller witnesses for eight incorrect variants | 8 |
| Ordinary correct-caller inventory | 885 |

An isolated child process additionally executes 228 calls using `PROT_NONE` or null roots. These cover terminal/error bypasses and provider-owned malformed-shape refusals. Four admitted normal calls place a read-only frame and writable runtime at both boundaries of guarded pages. The protected campaign adds 232 normally returning calls.

Eight separately compiled incorrect HIA callers must return normally and disagree with the oracle: wrong terminal classification, forcing the normal branch, truncated diagnostics, omitted action-collision refusal, narrowing the collision comparison to low32, wrong frame scalar, duplicate provider invocation and wrong terminal action. Each variant is compiled twice through the unchanged disjoint producer with an empty PATH, linked with sealed object inputs, and preceded by its correct-caller witness. A compile failure, trap or signal fails the campaign.

The complete intended inventory is 1,125 native dispatch calls: 885 correct ordinary calls, 232 correct protected calls, and eight incorrect compiled controls. A passing report derives the completed counts from retained observations. The saved seed, before-call/returned journal, complete guarded byte traces, protected-page images, source and tool identities, original native graph, controlled objects and compiled variant receipts permit readback. Loaded text, original objects, source snapshots and compiler qualifications are checked before and after execution.

## Standalone stack and runtime boundary

The observed standalone export requires 3,352 bytes including its reachable provider chain. One real call return slot gives 3,360 bytes. The unchanged policy requires `3 * 3360 + 4096 = 14176`, within the standalone 65,536-byte capacity. This calculation does not qualify the actual syscall stack.

Runtime integration must preserve the original provider object in the whole graph, pass the exact captured frame and runtime roots, and transport the complete bridge RAX result in the sixth argument register. Terminal action 16 must reach the original exit-publication owner; every other nonzero full64 result must reach the existing fatal path. A zero result must restore the captured-frame address to RAX before the unchanged saved-register restoration and RET. The full callback stack proof must include the new coordinator and original finish chain without relaxing the existing policy.

This component leaves the architecture boot source and runtime image builder unchanged. Guest executions, privileged host executions and architectural callback returns are zero in this standalone campaign. Full runtime qualification is pending and full Linux acceptance remains HOLD.

## Run

Use qualified original Core and disjoint producers:

```sh
python3 -B tests/disk_init_callback_dispatch_build_support.py \
  --core-compiler .toolchain/core-compiler/native-compiler \
  --disjoint-compiler-dir .toolchain/disjoint-compiler-complete \
  --output build/disk-init-callback-dispatch-component

python3 -B tests/test_disk_init_callback_dispatch.py \
  --native-report build/disk-init-callback-dispatch-component/report.json \
  --output build/disk-init-callback-dispatch-host
```

Each output directory must be new. The source package alone makes no execution claim; the retained local receipt records the actual observed result and exact qualified source identities.

### Reuse an existing finish provider

The component builder also accepts `--original-provider-report` pointing to the
original finish component's `report.json`. It validates that complete report,
its output location, the original source and object bytes, and both requested
compiler identities before compiling only the new dispatcher. The resulting
two-object ordinary graph retains the original provider row and path; it does
not rebuild the provider into a second directory. Without this option the
standalone build retains its existing behavior.

`python3 -I -S -B tests/test_disk_init_callback_dispatch_reuse.py` checks this
selection and readback boundary with seven unit cases, including unchanged
default behavior. These are host-side orchestration tests, not additional
native execution or guest qualification credit. Whole-runtime linking and
stack proofs remain separate requirements.

### Stack proof API compatibility

The syscall stack checker accepts both published selections:
`expected_dispatch_kind='hia-callback-dispatch-v1'` and
`callback_kind='native-dispatch'`. Their legacy equivalents are
`original-assembly-bridge-selection-v1` and `legacy`. An omitted selection
means legacy; explicitly supplied selections must agree. Unknown or conflicting
values fail before image or runtime-report access. The `--dispatch-kind` option
accepts either spelling. The callback transport helper also retains both
published positional forms.

The offline API regression compares complete reports and transport bindings
between these interfaces and checks conflict, unknown-value, CLI, and
deterministic boot-author refusal paths. It adds no native subject or guest
entries. Both native stack frames and both call return addresses remain part
of the bound, and the normal-return proof still validates the generated boot
source against its deterministic author.

## Completed local result

The [2026-12-18 local evidence](../compatibility/evidence/callback-dispatch-local-700684fd/README.md) records a passing 1,125-entry campaign, both preserved initial harness failures, 171 source inputs bound to exact Git blobs, and the complete 1,312-member evidence archive. The focused Make target and three-profile CI definition are included separately from runtime integration. No GitHub Actions or guest execution is inferred from this local result.
