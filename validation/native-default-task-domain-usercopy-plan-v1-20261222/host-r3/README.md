# Domain usercopy planner — ordinary host R3

The final host campaign made **1,030 ordinary native entry calls**, and the saved run replayed all 1,030 recorded returns with **zero new native calls or library loads**. This evidence qualifies the bounded domain planner and configuration binder on host buffers. It does not qualify physical allocation, a privileged transfer, a guest, or default-runtime adoption.

| Phase | Actual native calls |
| --- | ---: |
| Original domain/owner/paging/VM initialization and checks | 14 |
| Initial-state planner and binder matrix | 736 |
| Eight anonymous groups: owner check, VM check, then bind | 24 |
| Anonymous-state planning matrix | 256 |
| Total | 1,030 |

The anonymous groups cover both domains, active banks 0 and 1, generations 2, 3, 4 and 2^63, holes, the last anonymous slot, RW/RO/PROT_NONE permissions, A/D bits and distinct current/candidate records. These bytes originate in independent models. Native owner and VM checks then run on the actual retained host allocation before native binding and planning. No allocator transition, commit transition or physical grant is inferred from those model-established records.

The native run records 3 ctypes.CDLL attempts, 2 successful returns and 1 admitted library. The first negative control uses an invalid file; the second refuses after a real successful load but before admission. Neither negative control calls a HIA entry. A successful CDLL return is the counting unit; the dynamic loader may reuse a mapping. Four separate synthetic comparison controls reject changed return, readonly bytes, output bytes and guards; they are not HIA mutants.

Both original failed host attempts remain intact: R1 stopped in the tuple/list graph-metadata comparison; R2 stopped with errno 122 while the decoder used the default temporary directory. Both made zero subject calls and zero successful loads. R3 used the recorded private TMPDIR. The complete probe, wrapper, launch receipts, failure streams, source revisions and source-only/model-only controls are present.

Both final passes read the complete 266-file source set and retain exact snapshots; the observed project-read set equals that declaration. Each pass invokes objdump twice in the unchanged graph verifier. Observations retain complete buffers, guards, allocation identities, addresses, results and begin/return journal rows. The library receipt binds the complete sealed memfd file and full loaded text. Saved verification performs no new load.

## Published dependency and restoration

The sole old binary-evidence dependency is the exact objects-r2 capsule at commit bf26e23b4575191c1289af0c8f375eff32f6d357, under `validation/native-default-task-domain-usercopy-plan-v1-20261222/objects-r2/`. All 683 members were reread during packaging. It contains the four-object/14-record/5-rel32 graph, compilers and qualification records. Its compiler and gate counts are not new host work.

This archive contains every new raw observation, failed attempt, source/control snapshot and original durable-process stream. It is split for Git transport. Concatenate the parts in the order in `archive-index.json`, then verify the complete length, SHA256 and Git blob. The first tar member is `manifest.json`; its `files` mapping binds every payload member to bytes, SHA256, Git blob, permission mode and original absolute path. Extraction is unnecessary for complete readback.

Reports use absolute private paths. For saved replay, reconstruct the published object capsule and all report paths faithfully. The final 266 project sources are available under `payload/host-native-r3/inputs/` and `payload/host-saved-r3/inputs/`; match them to the reports' `source_inputs` paths. Use a fresh isolated Python process, the recorded private TMPDIR and the existing runner's `--verify-only ORIGINAL_REPORT --output NEW_DIRECTORY` interface. Inspecting these commands is not another replay.

System Python, standard library, binutils and dynamic-loader dependencies remain external; this is not a hermetic OS capsule. The ordinary stack qualification and host-buffer results do not establish a privileged caller's stack or mapping contract. Full Linux acceptance remains **HOLD**.
