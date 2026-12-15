# Independent ordinary VM-transition model and bounded cases

## Authored status

This package is source-only and unexecuted. It contains an independent ordinary byte oracle and a repeatable CaseStream for production checkpoint f96f67010828c8d5c333d931869723dfae08f843. No Python campaign or AST check, HIA compilation, native call, privileged operation, guest, or reference execution was performed while authoring it. All quantities below are static design counts and future assertions.

The author reviewed these files and their loop arithmetic. That is author self-review, not an independent review or execution qualification. This candidate changes no HIA, provider, ABI, builder, workflow, lock, capacity, stack policy, or Git ref.

New files:

- [default_task_domain_vm_transition_oracle.py](../tests/default_task_domain_vm_transition_oracle.py)
- [default_task_domain_vm_transition_cases.py](../tests/default_task_domain_vm_transition_cases.py)
- This document.

The proposal is conditional ordinary data. It grants no physical allocation authority, physical-zero completion, publication, live commit, activation, syscall completion, or runtime qualification. Physical addresses are never dereferenced.

## API and complete buffers

| Entry | Envelope | Current | Mutable output |
|---|---:|---:|---:|
| prepare | read128 | read122880 | proposal524288 |
| validate | read128 | read122880 | bundle1048576 |

The model returns:

    predict(entry, bodies, lengths=None) -> full_u64_result, complete_after_roots, JSON_native_info

Every supplied body must back both the nominal extent and declared length. A malformed model invocation raises ValueError; it is not counted as a native refusal. Ordinary wrong-shape rows have complete allocations and return full-u64 -EINVAL without changing any root. No inaccessible pointer, PROT_NONE, impossible high32 length, deliberate fault, or modified machine code is used.

Both read roots remain unchanged. prepare modifies only its first524288 output bytes. validate preserves the full first half and changes only the second half after preflight. Every newly allocated root has sixteen tail bytes beyond its maximum supplied extent. A future native host must add and journal its own guards around the entire allocation.

Only syscall nr is normalized to low32 by the original request model. Other scalar fields retain their full widths. PMM/map/shadow native-result fields are zero-extended u32; request, owner and stage results remain full u64.

## Independent relations

The oracle never reads HIA or interprets HIA control flow. It composes the prior independent request/state/owner relations with the pool model's arena-set PMM relation. New map and shadow functions operate on ledger sets and table words. The old native test file is not imported.

The existing pages_operation model covers complete original count/allocation/release semantics: request/reply/state ordering, exact-used sentinel, arena order, absolute page alignment, reserved prefix, full reply, refusal statuses, bitmap and free-word changes. The wrapper passes only the exact metadata-used prefix and preserves the unused4096-byte tail.

The new map_relation describes original tags0..11; phase0 delegates to the established independent request relation. The new caller invokes only tags1..5. shadow_relation describes all eleven original modes, while this public campaign reaches only its runtime subset. Unused helper modes are not claimed as caller coverage.

Original reference identities:

| Provider | Git blob | SHA-256 |
|---|---|---|
| PMM pages | 05c6ff5f9a0b51c824bfe425713aac375992d8b6 | d54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c |
| Map | 0d384efbc7d92e1ff6ffbcada1fb5be83343c2ce | 8957d25ab00d45aecdded792b89040804f618d493fed9e35a5c1abfa034d088a |
| Shadow | fe90088d02b1ae217f12d2c6ba182f16792a393f | ac27706cba785171bcec24c4f8a2face853f54e29e4c5e014b9bdee8e4f5d9ba |

The PMM whole adapted source identity is92e3be9e0cb4244aef5840b6f66bb95f7f7da31bc2e422e1801103f9d342976c, with only the specified header/export/first-function naming adaptation. The old model blob8fb9d238776a1fb41c13445e990dffea1c3335b6 was read as a reference only; its native loader is absent from the import graph.

## Full proposal, attempts and private effects

| Offset | Bytes | Contents |
|---:|---:|---|
| 0 | 256 | All32 outer header words |
| 256 | 127872 | Complete original request plan |
| 128128 | 122880 | Full private context |
| 251008 | 128 | Two64-byte count records |
| 251136 | 270336 | Sixty-four4224-byte step rows |
| 521472 | 2816 | Required zero padding |

prepare clears the whole proposal before the original request relation. Early current/phase/policy refusals therefore leave a cleared proposal. A later request-generation refusal retains the original inner snapshots, canonical request, owner and reply already written; the model does not invent rollback.

After request success, the entire current context is copied, exactly80 diagnostic bytes are cleared, and all specified header words are seeded. The current header/state/live owner/selected table and domain/opaque suffix remain unchanged.

Outcome1 is RETURN_ONLY. Outcome2 is a private mmap stage with pending zero obligations. Outcome3 is a private munmap/protection stage with no new-page zero requirement. All three keep zero-completed, publication, commit and actual-syscall counters at zero.

A capacity RETURN_ONLY preserves the inner request's NEXT disposition, staged-owner copy and first PMM count. It does not rewrite the original request report. A direct request RETURN_ONLY invokes no PMM count. Both cases contain no step or zero obligation.

Each step row contains request32, reply24, widened u32 at56, obligation64 at64, and complete4096-byte after-metadata at128. The first before-image is proposal123488/4096 inside the original request plan. Each later before-image is the preceding row's full after-image. Private context20480 holds the full before-image for each call.

Attempted increments before the PMM relation. The complete after-image is retained before status, reply, address/index or metadata-transition acceptance. Only complete acceptance increments accepted. Failed requests, replies, after-images and prior accepted rows remain; later rows stay zero.

The allocation relation compares all4096 bytes. It requires one previously clear selected bitmap bit, the exact returned arena/address, a free-word decrement of one, and every other byte unchanged. Release first binds reply.page to request.page, then uses the same full relation with after/before exchanged. Counting or sampling bits is insufficient.

Count requests are exactly[2,0,0,0]. Raw u32 and full reply status must be zero, index UINT64_MAX, free count exact, and every metadata byte unchanged. The before-count and after-count records include the original request and full reply.

mmap checks total capacity before allocating. Each request is[0,1,0,0]. An accepted step records the full zero obligation before retaining its numeric address. The eight obligation words bind version, page, arena index, used bytes, domain bounds, ordinal and required1. None proves physical zero.

munmap visits the complete first/count interval in slot order and skips holes. Only nonzero current owners create release rows. Accepted releases, not interval width, determine free-after and touched. Protection performs no allocation/release and preserves every staged-owner byte except book generation.

The public design covers every allocation/release prefix1..64, multiple arena layouts and holes. Every successful proposal assertion walks the full metadata chain. All64 retained rows have targeted header/free/bitmap/tail mismatch cases. The helper relation supports failed steps, but the public campaign does not inject corrupt providers or claim otherwise unreachable PMM failures. Public late-effect witnesses are original request exhaustion and full-recompute mismatches.

## Ledger, ownership, shadow and validation

The map transition uses the exact first/count/generation and operation. Only operation1 gets32+8*count request bytes; the others get32. Original ledger canonicality, range, length, expected generation, MAX, frame bounds/uniqueness and operation-specific holes are preserved.

The staged map reply must equal[0,generation+1,first,count]. Whole selected-domain owner checking precedes final count and shadow. Its full-u64 result is retained; nonzero becomes caller EIO. Protection preserves all4640 owner bytes except relative4112..4119.

The full shadow request contains transition32, old544-byte ledger, new544-byte ledger and selected4096-byte table. All512 entries are validated. Protection preserves allowed A/D bits; mmap creates the specified attributes; unmap clears removed slots. The opposite private table is the only shadow destination. Touched must be positive and exactly match allocations, actual releases or protection prefix.

The original state stage_check runs on full config64/current122880 after shadow. Current admission, next generation, owner and all candidate PTEs must hold. Stage consistency still grants no zero/publication/commit authority. Complete private bytes outside the allowed intervals remain unchanged, including unused address vector, legacy packets, scratch, current owner/state, domain, VFS region and tails.

validate first checks exact shapes, outer magic/version/outcome, zero-scope words, extent/reserved and bounded counters. This is only preflight. The whole128-byte envelope and122880-byte current snapshots must match before writes.

It then clears and recomputes the complete second524288-byte half. Nonzero recomputation preserves all private effects and propagates the result. On success it compares every byte of the first and second halves, including full snapshots, all metadata rows, obligations, unused rows and padding. A mismatch returns EIO even when the work half is READY. Nonzero return never reauthorizes an old or recomputed proposal.

The cases separate current-before-phase/policy, phase-before-number, policy-before-map-errors, count-zero-before-generation-MAX, header-before-freshness, freshness-before-recomputation, original late refusal and complete-byte mismatch.

## Bounded retained-root protocol

campaign(seed) returns (CaseStream, design). Construction does not iterate rows. Repeated iteration reconstructs identical records from the retained32-byte seed.

Every row has name, entry, category, before, lengths, root_ids, reused, lifetime, release_after and row_protocol. before contains the whole allocated root including tails. One lifetime is live at a time. The generator stores no list of all rows or all payloads. Sixteen base fixture contexts are bounded; finite name/ID descriptors still grow with the inventory. The live-payload limit is not a claim about total Python RSS or temporary serializer copies.

Reused IDs require the entire prior after-image without a prefix shortcut or reset. A real host must retain the same allocation and payload address. Current live allocation ranges must remain disjoint. A new ID may reuse an address only after the previous allocation has been fully journaled and retired. An old ID can never return.

release_after contains every live root, including nonarguments of the last call. Thirty-two lifetimes retire48 dormant roots. A host must read their complete original bytes, guards and addresses before and after the final call, save the whole after-image, then retire them. A modeled dormant root is not an actual observation. The same condition must be enforced on journal replay.

The maximum designed live payload is:

    2*(128+16) + 2*(122880+16) + (1048576+16) = 1294672 bytes

Those five roots need another640 bytes if a host adds64-byte guards on both sides. Python/host lifetime retirement is not HIA reclamation, task teardown, or authority to free physical memory.

## Designed inventory, not observed execution

| Category | prepare | validate | Entries | Reuses | Allocations | Lifetimes |
|---|---:|---:|---:|---:|---:|---:|
| retained-transition-lifecycle | 64 | 96 | 160 | 416 | 64 | 16 |
| retained-complete-freshness | 32 | 64 | 96 | 208 | 80 | 16 |
| fully-allocated-shape | 30 | 30 | 60 | 0 | 180 | 60 |
| current-first-refusal | 80 | 0 | 80 | 0 | 240 | 80 |
| request-scalar-policy | 88 | 0 | 88 | 0 | 264 | 88 |
| capacity-and-rounded-length | 112 | 112 | 224 | 336 | 336 | 112 |
| all-allocation-prefix-lengths | 128 | 128 | 256 | 384 | 384 | 128 |
| first-fit-layouts | 64 | 64 | 128 | 192 | 192 | 64 |
| release-holes-and-ranges | 80 | 80 | 160 | 240 | 240 | 80 |
| all-release-prefix-lengths | 128 | 128 | 256 | 384 | 384 | 128 |
| protection-and-pte-permissions | 288 | 288 | 576 | 864 | 864 | 288 |
| partial-enomem-protection | 120 | 120 | 240 | 360 | 360 | 120 |
| generation-and-full-u64 | 84 | 84 | 168 | 252 | 252 | 84 |
| validate-every-outer-header-byte | 0 | 512 | 512 | 0 | 1536 | 512 |
| validate-complete-snapshot-freshness | 0 | 384 | 384 | 0 | 1152 | 384 |
| validate-every-count-record-byte | 0 | 256 | 256 | 0 | 768 | 256 |
| validate-all64-metadata-rows | 0 | 512 | 512 | 0 | 1536 | 512 |
| validate-step-header-and-obligation | 0 | 128 | 128 | 0 | 384 | 128 |
| validate-unused-rows-and-padding | 0 | 268 | 268 | 0 | 804 | 268 |
| validate-all512-shadow-words | 0 | 1084 | 1084 | 0 | 3252 | 1084 |
| validate-inner-request-and-owner | 0 | 128 | 128 | 0 | 384 | 128 |
| validate-late-private-refusal | 0 | 16 | 16 | 0 | 48 | 16 |
| opaque-input-preservation | 64 | 64 | 128 | 192 | 192 | 64 |
| seeded-retained-sequences | 64 | 128 | 192 | 480 | 96 | 32 |
| output-patterns-and-tails | 8 | 8 | 16 | 0 | 48 | 16 |
| first-refusal-combinations | 10 | 10 | 20 | 0 | 60 | 20 |
| Total | 1444 | 4692 | 6136 | 4308 | 14100 | 4684 |

The18408 root arguments comprise14100 new allocations and4308 retained uses. The generator has literal assertions for both entries,26 categories, lifetimes, retirement counts and peak live bytes. These are unexecuted designs.

| Protocol result | Designed entries |
|---|---:|
| 0 | 2520 |
| full-u64 -EINVAL (-22) | 198 |
| full-u64 -EIO (-5) | 2952 |
| full-u64 -EAGAIN (-11) | 420 |
| full-u64 -ENOSYS (-38) | 14 |
| full-u64 -EOPNOTSUPP (-95) | 24 |
| full-u64 -EOVERFLOW (-75) | 8 |
| Total | 6136 |

Protocol returns differ from planned Linux values in successful proposals. A planned -ENOMEM may be successful capacity RETURN_ONLY or successful partial-protection staging.

Coverage includes each outer-header256 byte, both count records'128 bytes,128 envelope snapshot positions and64 current snapshot positions per domain, every allocation/release prefix1..64, eight first-fit/holes layouts, zero capacity, full-u64 generations, low32 nr, all supported protection values, legal P/W/A/D combinations, all512 shadow words, low/high bytes of all16 row-header/obligation words in first/last rows, all unused rows' endpoints, padding edges, opaque bytes, output patterns and retained sequencing.

The64 current-snapshot mutation positions are sampling, not an assertion that every122880 input byte was independently mutated. Every comparison still uses complete input/output roots, full snapshots and the whole proposal. Counts name call entries, not a claim of unique mutation mechanisms or independently observed provider entries.

## Qualification boundary

All model attribution has model_only=true and observed_import_calls=false. Direct/nested provider paths are mathematical predictions, never independent native import counts. Actual native/compiler/guest/physical/zero/publication/commit/syscall counters remain zero.

The source graph's planned eight objects,26 records,12 relocations,15 exports,8576 metadata bytes,44 object compilations and8 original gates remain external builder requirements. No existing object/text margin supplies proof for the new caller. The unchanged stack formula and65536-byte limit apply to every export.

Before native use, root must review the full source and dependency identities, obtain real strict compilation/gate/stack evidence and actual object pins, and review a separate ordinary host runner. A separately authorized pure-model audit must retain complete evidence and MODEL_ONLY status; it cannot grant native credit.

A physical coordinator must independently serialize the real domain, reproduce each original PMM step in order, record each physical-zero result before a subsequent physical step, recheck freshness and use qualified publication/commit paths. This precomputed ordinary proposal cannot prove that an original physical zero would have succeeded or that later precomputation happens after an earlier physical action.

## Immutable source closure and adoption selector

| Source | Bytes | SHA-256 | Git blob |
|---|---:|---|---|
| Production HIA | 72681 | `ab913b9f3f524518de3795026aadd4fabcb5fc9cc7c5672c9d0937b257ad48a2` | `4516f363b062652381aa84a145a64520d79624ad` |
| Production ABI | 48229 | `e352eca9d8f5057c3396d2dc5324f7af89085dd6a06ec39d496cbb032d85659b` | `2d32f0f2d009cff22cdc1ff7c0da9af881323b4d` |
| Production document | 25296 | `95eadf6546b911350c44473c71914c6008476e7bbf4f63b0d80279c44dca1109` | `3b28854499cf38ad0a1573fc099294e141668959` |
| New oracle | 28189 | `9acfa6ac17793fdd790f619f55a0b6c1557d8c13f18099c496fe2474d4fddd64` | `fcd70c8acd7fdb0474882fff8845856bbf9c05e1` |
| New cases | 44517 | `5eacc6b961fbacaf3be0817a948070239ebcc771f8bc3e818cd722f418e44ed0` | `11eebad5e852f55fc6c84ff980729ac34b28193b` |

The ten prerequisite files are recorded verbatim in MODEL_SOURCE_IDENTITIES. Their complete local import closure consists only of those files plus the two new model/case files and standard-library modules. No model source is imported from an artifact or an unbound path.

| Prerequisite path | Bytes | SHA-256 | Git blob | f96 relation |
|---|---:|---|---|---|
| tests/default_task_domain_vm_request_oracle.py | 11908 | `b40ee6630de9f563e1ac8ae0c2ffb6767b3978e4fc4036b03971b6780590893c` | `e39cc04edff1433343b3962173f18252881e3fc3` | materialized exact blob |
| tests/default_task_domain_vm_request_cases.py | 43707 | `e03440a718b04023ad09508179d32eb1b3937794bb0a6f1267874a42ca8635c5` | `14dbf211400e56c28d35e454bb27670df6bd0a01` | materialized exact blob |
| tests/default_task_domain_vm_state_oracle.py | 10722 | `194884de766bcd93fbe80bae60c6eb8a4315b9a5a6a6b5ab4e6d2de0924797f3` | `82515378fdef4d7134c12b485738ba068f6d17e9` | materialized exact blob |
| tests/default_task_domain_vm_state_cases.py | 38877 | `af7b3234e294a931789ab496224f2ab04821961bb68ce87f4c62d099199bca7a` | `4af1199c59d21e742c9b6289de20a5835f13dfd7` | materialized exact blob |
| tests/default_task_domain_paging_oracle.py | 8036 | `26ca34225d4df3e6fdac36661fdbfbf8a25aeeff6def4149fd609a353cb85b9e` | `285eabaf5859c436aba1370ce2d64166c0f5f5f6` | materialized exact blob |
| tests/default_task_domain_paging_cases.py | 28345 | `507bc0f16ff8d2aa9f4c357bbfc62a1fa2787709128d3f93d3ddbf36e34e25b4` | `38708401cde571823ef87c051b166a352620d570` | materialized exact blob |
| tests/default_task_domain_owner_oracle.py | 14929 | `6582a7ddeb7a5b5e02c28a11665e2843e5508525b4b2a5d2d886a131ee5059d3` | `1317755393f171f70a79cfa27a83c77d55811519` | exact existing |
| tests/default_task_domain_owner_cases.py | 30251 | `61604418f13b82c14ed4dcea63b579510e26d14bc46111d7ce4a23ab8c9ff1a1` | `0a0ddbaf0dd3380671fc014eec274d5c081d5af7` | exact existing |
| tests/default_task_pool_pair_oracle.py | 26379 | `0806276596431574f1948bd6660f9a482ef4eae491234a85a490a75186e8d8d4` | `c96dc5e12b33124648e1a16e2d76aa9b3bc0481e` | exact existing |
| tests/default_task_pool_pair_cases.py | 37636 | `e42c7d1bcc5319989d42c5f765a0e1a4835bf8dcf6e15ef039fd52a3a8d6da85` | `0d3031ef96f8ddeb2aa21f984509cc8d4493cb5e` | exact existing |

The f96 tree has the four exact owner/pool files but lacks six already-authored request/state/paging models. The candidate materializes those six exact existing blobs without changing their contents. Its selector is nine added files: three new transition files and six dependency copies. There are no modified existing files.

Root's later frontier9900f290d89fcf3fb5703ec7dbf2ae7d469c2377 is reported to contain all ten prerequisites. Adoption there must select only the new transition files and preserve every existing model byte. Never regress that frontier by replacing its whole tree with this f96-based parent. A different model hash requires explicit reconciliation.

This checkpoint retains the original f96 source/ABI and e280 state-model pins. The request-frame repair9ec4739d72aa1a2f7bf71f12f9d19fbb11808990 was reported during authoring, with unchanged ordinary semantics but new source/ABI identities. It is not silently substituted here, and this model authoring grants it no compile or stack credit. Once root adopts a new production dependency set, update those identity constants explicitly and preserve original evidence attribution.

The cases' ORACLE_SHA256 binds the oracle above. A future harness must bind all twelve model source bytes, this document, and its own source/tool/production closure. These static names and hashes do not replace a complete saved/current/Git-blob readback.
