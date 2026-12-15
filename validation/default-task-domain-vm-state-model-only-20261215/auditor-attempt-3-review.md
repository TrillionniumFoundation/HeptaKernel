# VM-state model auditor: proposed third attempt

Status: authored and AST-parsed; not executed. The original eight model/case files are byte-identical to the source snapshots retained by attempts 1 and 2. This proposal changes only the auditor's runtime storage containers.

## Preserved failures

Attempt 1 exited 137 with no final Python report. The last saved phase was complete-model-row-recomputation after construction of all 4,461 rows. Its original inventory contains 429 complete JSON lines and a 1,301-byte fragment for index 429. The raw file remains untouched.

Attempt 2 also exited 137. Its last saved phase was serialize-complete-model-roots after construction of all 4,461 rows; the recorded peak RSS immediately after construction was 536,368 KiB. The partial case archive and 7,875 block files remain untouched. Neither attempt is MODEL_ONLY_PASS. The cause of either SIGKILL is unconfirmed.

## Explicit runtime container adaptation

The original cases.Suite class, its original __init__ and add function objects, and the original campaign function object are retained. Only during the one campaign call, the cases.Suite global is temporarily replaced by a factory that invokes that same original constructor, then substitutes its initially empty rows and states containers. A finally block restores the original class even on failure. The original methods and campaign object are compared by identity after return.

This is a storage-adapted campaign execution. It must not be described as an unadapted campaign run. The report exposes runtime_only_storage_factory=true, storage_adapted_campaign=true and unadapted_campaign_execution=false. Source snapshots and every original literal/count assertion remain unchanged.

DiskRows preserves append order, repeated iteration, integer indexing (including negative indices), and len. These cover the original Suite/campaign's actual sequence operations. Slice indexing is explicitly unsupported and would raise; the frozen case source uses no row slices. Each append saves and fully reads back the complete original bytes before returning; every iteration/index access reconstructs the same complete root bytes and original tuple fields.

DiskRootMap implements get, indexing, assignment, membership, insertion-ordered iteration and len. Updating an existing key keeps its insertion position. It stores only small root descriptors in memory. Every root read restores all chunks and returns the entire bytes object. The original Suite.add therefore continues comparing full previous bytes before admitting reuse.

## Complete data custody

All root bytes are split into at most 4 KiB chunks. New chunks use deterministic gzip mtime=0 and are reread after writing. Existing chunks are accepted only after decompression equals the complete input bytes. A descriptor includes byte length, SHA256, Git blob identity and all ordered block references. Root restoration verifies every block length and SHA, the whole-root identity, and returns the complete bytes.

Only one row's reconstructed roots need remain live while iterating. No collection caches all root payloads and moves them to disk later. The generation's appended record files are consolidated as a complete deterministic compressed JSONL after all original campaign assertions pass.

The separate replay again restores complete original roots. Reused roots are compared as full bytes against the saved prior result, not merely by hash. Every actual model result, full-u64 status, complete root identity/block references, model-only effects and continuity check is journaled before advancing. All 4,461 rows, 9,191 root arguments, 2,636 reuses and 6,555 logical allocations remain required.

## Scope

Only eight predeclared Python model/case modules and the standard library may load. Build helpers, host runners, ctypes and subprocess/native boundaries remain refused by the existing auditor. No HIA compilation, native subject call, guest, page-table activation, fault probe or physical access occurs. Model import paths remain model attribution; stage consistency does not authorize a commit.

Root review is required before the third attempt. The first two complete raw failure directories and original auditor versions will not be overwritten.
