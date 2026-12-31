# Full-width callback dispatch candidate v1

This independent ordinary HIA entry closes the classification-width gap for a full-u64 bridge control result. It does not replace the original u32 bridge contract or adopt a new runtime route.

- Source: `src/disk_init_callback_dispatch_fullwidth_v1.hepta`, 1510 bytes, SHA256 `0aefe0bb23d8f0ada3f2922f302bedc1e940c4c016f9af869928e384ca702bc8`.
- Export: `native_disk_init_callback_dispatch_fullwidth_v1(readbuf,mutbuf,u64,u64)->u64`, six register words, ordinary contract1/effects14.
- Import: unchanged `native_disk_init_callback_finish(readbuf,mutbuf,u64)->u64`, five words, one external call.
- The author verifies a complete source inverse to original `f854552c4cd42f543e643f0c79fbd2f0aafcab26ebab8975e434d19aa0bd35f1`.
- Only exact u64 zero reaches finish. Only exact u64 16 retains the original process-exit action. Every other nonzero result is returned unchanged without root payload access.
- The original finish-result collision rule remains: exact16 becomes -EPROTO (-71); all other full-width provider results and effects remain intact.

The bridge control result is not user raw.RAX. This candidate does not deliver an errno into a frame, install an exec image, or turn private admission zero into terminal completion. A bridge may return normal zero only after actual normal-return or error-frame delivery is complete. Exact16 is the existing process-exit control, not an interpretation of arbitrary positive exec-admission status.

## Actual front-end result

The original 853923-byte disjoint compiler, SHA256 `f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07`, compiled stdin twice with PATH empty. Both exited zero, wrote empty stderr and produced identical 2480-byte ET_REL objects, SHA256 `1ceed6556f30cd74946b102a0cea90f8e89bc4766652a9fc77b335836efd141e`.

Read-only inspection bound both ordinary ABI records, complete symbol identities, one rel32 call, and the complete 953-byte text (SHA256 `7b10579a9c5b56de662b21fa2d733342cf931187c8e06aa1d68b8a8ec12d049f`). No generated object was linked, loaded or called. No whole-graph stack or runtime qualification is claimed.

The first attempt's two compiler invocations also succeeded, but its initial observer incorrectly assumed the public export occupied the entire text. The actual compiler emits a 99-byte public adapter at offset854 and its internal body before it. The tool-return records for both attempts and the read-only diagnostic are preserved in `validation/callback-dispatch-fullwidth-v1-20261231/source-checkpoint-readback.json`. The executor replacement removed the original local attempt directories; their per-invocation stdin/stdout/stderr files and ELF objects have not been completely recovered. These retained observations are not a complete raw compile capsule. A future independent compile attempt cannot recover or replace those original files. The corrected observer checks the exact public symbol interval and hashes the complete text without claiming reachability.

## Actual owned-byte source validation

After immutable Git restoration, the separate v2/attempt-01-source-data completed with exit0: 48 fixed cases, five source-weakening controls and four original-width witnesses, 57 executions total. The exact original finish body was interpreted 21 times; the maximum shared instruction count was 832 under the unchanged 20000 limit. All roots are owned byte arrays; no generated object or host pointer was executed or dereferenced.

The fixed cases contain 28 nonzero statuses, four nonzero routes whose roots reject every descriptor and payload access, four zero/normal calls, five invalid-shape pairs and seven explicit provider-result overrides. An override changes only the returned result after the original finish source has executed; its real source effects remain observable. The checks bind the full frame, every runtime byte, the 40 byte-store sequence (phase13, result, wrapped counter, frame scalar, phase11), and the other 480 preserved runtime bytes.

The controls detect low32-zero routing, low32-exit routing, unconditional finish, diagnostic truncation and removal of the original exact16 provider collision rule. These are interpreted source variants, not compiled variants. The four legacy-source witnesses use full-width values outside the original bridge's u32 result domain and demonstrate why a future full-width route requires adaptation. The universal nonzero claim follows from the exact u64 comparisons in the pinned source; finite tests are concrete examples and sensitivity controls.

The complete evidence is in `validation/callback-dispatch-fullwidth-v1-20261231/data/`: 607 members, 540 files and 876547 payload bytes, including full before/after roots, traces, sources, assessments and original command streams. The 30848-byte XZ archive has SHA256 `96849eb073f73d32d7e79fbeac9cdc5b187d94aa4f5c91d0a62cf1b6e70f7d8d`. Independent restoration verified all bytes and modes, the exact member set and a single XZ stream. This capsule contains no recovered compiler raw files. The previous source-checkpoint receipt is historical; this later data attempt is separate.

## Remaining return-frame boundary

In frozen `src/disk_init_usercopy_frame.hepta`, the public bridge returns u32 control. Its `result` block stores the full user result in context79272, then the unchanged frame adapter writes it to raw-frame112 (saved RAX). Successful error-frame delivery therefore returns bridge zero while the user result can be negative. This candidate preserves that split; it never invents or writes a user errno.

The original architectural labels `callback_dispatch_arguments_site` through `callback_finish_restore_return` already preserve full RAX in R9, compare exact action16, reject other nonzero results, and reload the captured-frame address into architectural RAX. `tools/build_disk_init_runtime.py::callback_dispatch_binding` binds those bytes. This ordinary six-word candidate needs no new privileged import to express its classification rule. Actual adoption still requires separate full source, transport, linked-object and stack qualification.

A future full-u64 exec terminal needs its own explicit result contract. Truncating into the existing u32 bridge, reinterpreting a private admission zero as completed terminal work, or importing an unapproved privileged terminal through an ordinary interface does not satisfy that contract. The callback classifier grants no hardware or cleanup authority. Its frame-address scalar remains opaque; provenance, equality to the captured root, stable exclusive ownership and return-frame validity remain caller obligations.

The source-contract fields remain source-only and default_runtime_adopted=false. Original dispatch, finish, callback transport, compiler allowlists and default runtime are unchanged. No new link, whole-graph stack, generated subject, guest or CI campaign was performed.
