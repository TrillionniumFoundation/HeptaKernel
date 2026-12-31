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

Source/data routing tests were not dispatched before that executor loss; these source-contract fields deliberately remain source-only and default_runtime_adopted=false. Original dispatch, finish, callback transport, compiler allowlists and default runtime are unchanged.
