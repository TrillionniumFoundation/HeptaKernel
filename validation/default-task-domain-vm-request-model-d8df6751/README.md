# Complete VM-request model execution and root adoption

The exact independent request oracle and bounded CaseStream authored at `d8df67514a667d5391bd8ca759b03700b69fdbb2` have now completed an actual **MODEL_ONLY_PASS**, with process exit 0. The original authored document retains its source-checkpoint status; this directory records the subsequent execution.

## Actual observations

| Observation | Actual result |
| --- | ---: |
| Complete case rows | 4,600 |
| Prepare / validate | 2,120 / 2,480 |
| Categories | 26 |
| Root arguments | 13,800 |
| New root IDs / retained-root reuses | 12,504 / 1,296 |
| Completed lifetimes | 4,152 |
| Retired IDs still live at completion | 0 |
| Maximum live roots / payload bytes | 5 / 501,840 |
| Journal events completely replayed | 9,200 |
| Nonargument roots retired / affected lifetimes | 48 / 32 |

The command completed in 80.63488874900213 seconds; the auditor's measured run body took 80.50247552499786 seconds. Its process peak RSS was 91,784 KiB on Linux. Stdout is 2,377 bytes with SHA-256 `e5c47690734982570c44c8d9ec018bb7fe338c632b2a20487b973d7c0c6eecf0`; stderr is empty.

These are ordinary Python model observations. Native compilation, subject-library loading, native subject calls, guest execution and physical address access are all zero. Logical root lifetime checks do not observe actual native allocation addresses. The explicit auditor performed 4,600 predictions; the case generator also makes its own internal predictions, whose total is not claimed to be 4,600 or separately measured.

## Independent review and exact source closure

Root read the complete new oracle/case-stream source and contract document, then matched all ten model modules and the document to their published Git blob, byte count and SHA-256. All ten Python files passed AST parsing. The state oracle is the exact two-pin version `194884de766bcd93fbe80bae60c6eb8a4315b9a5a6a6b5ab4e6d2de0924797f3`. No old Suite or campaign was invoked and no storage adapter or model reset was applied.

A separate agent's full read-only review is retained at `validation/default-task-domain-vm-request-model-peer/`, from commit `b968207881d8a78c918a89c961dc3f8be354dbd9`. It compared the request HIA, full original map phase-zero paths, book guards, current-state model closure and all 26 case families. Its 4,152-lifetime and 48-nonargument-root static inventory was independently confirmed from the actual complete journal.

The new root auditor is `tools/audit_default_task_domain_vm_request_model.py`, 18,581 bytes, SHA-256 `5d66f65f4b26903767d7fe02663a17f67be0adb070e56121f6da396a01afdf3d`. It accepts only the complete pinned ordinary model source closure. It journals full before payloads and full actual model output before byte/result invariants, compares every reused full prior root including its tail, rejects retired-ID reuse, and retires every live root only at the declared lifetime boundary. Its final replay reads all records and all full payloads without another model prediction.

Every expected first-refusal, full-u64 arithmetic, phase policy, snapshot freshness, complete owner/plan relation, early unchanged READY and late private READY case is exercised through the original generator assertions. A READY header on a refused operation provides no new authority.

## Complete evidence and reconstruction

The complete archive has **16,096 members**: a manifest and 16,095 original evidence files. Its payload files total 31,932,679 bytes, including compressed exact root payloads, all source snapshots, the full original journal, reports, command/output records and readback data. The 16,072 unique root payloads represent 2,045,118,956 raw bytes and occupy 11,665,931 zlib bytes. No full root bytes are replaced by hashes alone.

The 9,805,576-byte archive has SHA-256:

`7fe2e905ed59681e6228f18055dedb541c2420320fe48040f2a4178ea7d4f4a8`

Read `parts/index.json`, verify each listed part, concatenate the 19 parts in the listed order and verify the complete archive hash before extracting. Root reread every archive member against the original complete bytes and mode, then verified the ordered full-byte part reassembly. `complete-manifest.json.gz` supplies the full independently readable manifest; `model-report.json`, command/stdout/stderr, source pins/syntax and lifetime readback are also provided directly. All 28 original delivery files were uploaded and returned their exact expected Git blob IDs.

The packaging source is retained as `package-evidence.py`. It is an evidence packaging program, not another model, native or guest execution.

## Remaining implementation boundaries

The separate five-object request compilation at `b9be24059e10ce2f1ec2b9949b3c2bcfc122b348` is pending its actual complete result. The authored request host still requires all five independently observed object hashes, all original provider bytes, all 11 fixed stack paths and full actual native byte journals before qualification.

The new PMM-transition HIA source is a separate proposal-level candidate undergoing independent review. This model PASS does not qualify PMM, page zeroing, VM publication/commit, Linux syscall completion, hardware provenance or resident storage. Full Linux acceptance remains **HOLD**.
