# Released TLS-call source binding and current owned SET replay

This batch repairs the TLS-call release reconstruction and its current owned TLS SET consumers without changing the released lock, frozen bootstrap, transport qualifier, canonical checker, typed checker, or HIA provider bytes.

## Source identities and execution path

The immutable TLS-call release is commit `3674c212e06ffd0466b3c8803ec6c21f128fe2be`. Its original 59-file source map has canonical SHA256 `450a2ad6c48435898468d6b1aa76ad72c1f1ce3359ca7c8f78da76c81cdba360`; the separate unchanged toolchain lock has SHA256 `569522343333a3d6be0ddc5a150d4baaa59eeb21307415342e6689326a897c8f`. The new `source-inputs.json` was derived from those actual Git source blobs and reproduces the map already bound by the release lock.

The CI failure arose when an unchanged release validator was asked to validate the old release against current checker bytes. The shared `materialize_released_source.py` now creates a separate exact source closure from the pinned clean Git checkout, validates the map against the unchanged lock, and rereads every saved path, mode and byte. No current checkout is replaced.

The new `tlscall_released_source.py` verifies that materialization before and after executing the unchanged frozen validator in an isolated Python subprocess. Current prelink and five-object coordinator builders accept the explicit `--tlscall-source-report` argument and bind its complete identity into their reports. The previous strict current-source validator remains the default when that argument is absent. There is no automatic fallback.

The TLS-call workflow distinguishes the current workflow commit from the frozen producer source commit. The unchanged original receipt collector runs from the genuine frozen Git checkout; its source commit remains the release commit. The current workflow commit is separately recorded. Both TLS workflows execute the already published shared materializer's positive and negative controls. The owned SET workflow retains its original host, PC/Q35 guest, stack, object, provider and final receipt gates.

## Completed fresh execution

| Campaign | Actual observations |
| --- | --- |
| Released TLS-call bootstrap | Two identical 856,231-byte bridge compilers and four identical 890,814-byte full compilers |
| Released ordinary transport | 84 caller entries, 252 arithmetic-double entries, 84 ordinary-copy entries, 86,016 complete root bytes and 10,752 guard bytes compared |
| Current original-profile prelink | 40 admission/refusal gate calls, five original objects, 18 ABI records and eight external calls |
| Current owner host | 7,733 calls: 177 initialize, 4,185 validate, 506 begin and 2,865 complete; 1,755 reused-root observations |
| Current coordinator host | 236 calls: 81 initialize and 155 SET; 140 allocation reuses; 249,216 backing bytes and 30,208 guard bytes compared |
| Current PC and Q35 guests | Two actual boots, 192 entries, 72 applied observations, 112 logical refusals and 24 shape refusals |
| Guest state and stack | 384 hardware-state observations, 393,216 complete root bytes, 36,864 guard/spare bytes; 45,808 required stack bytes within the unchanged 65,536-byte budget |

The full compiler SHA256 remains `47bbf68b9567fb1884090dfefb5946c8d1fd14d240f5a9c57f20b72ec8a1edd4`; the original qualification digest remains `d3fa2079320ea23d57d47ec562818f90c0dcf18a4ea4e6c07a6701598681c485`. These are newly executed reproductions of the frozen release, not a current-main source qualification.

The two guest runs used the original QEMU 10.0.13 executable with SHA256 `d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067` through the separately identified, manifest-verifying private wrapper. Reports distinguish the wrapper and raw executable. The native stack decoder was the signed private Binutils 2.44-3 extraction recorded in the preceding current-checker evidence capsule; no system packages changed.

## Saved verification and refusal controls

The original frozen TLS-call receipt collector succeeded after rereading 3,521 retained files, exact project sources and both genuine upstream checkouts. The unchanged current owned SET collector succeeded against a clean private Git snapshot, independently reconstructing the owner observations, coordinator host observations and complete guest captures. The private snapshot commit `fd603ca1f52d06d79f8907f238adfe9b34ecb943` is only an operator source identity. It was not pushed and is not a GitHub Actions run. `owned-local-source-snapshot.json.gz` and the phase reports make that attribution explicit.

A separate guest `--verify` replay passed. Saved verification invokes no compiler, ordinary subject or emulator. The shared materializer again passed three positive and twenty negative controls. Three positive and seven additional current-consumer controls confirmed that omitting, nulling or altering the explicit frozen receipt, changing the qualified lock, or fabricating release/runtime qualification is rejected. The strict current validator also rejects the frozen compiler under current source identities. Those controls mutate only in-memory report copies.

All three affected workflows parsed with PyYAML 6.0.3; all 28 shell blocks passed `bash -n`, and all four embedded Python blocks parsed. This is structural validation, separate from an actual GitHub Actions result.

## Durable evidence and limits

`publication.json` records previous/current source Git blobs and the compressed/uncompressed identities of the complete reports. Gzip timestamps are zero. The complete bootstrap, materialization, prelink, owner, coordinator, guest, original collectors, controls, workflow review, phase and source-attribution reports are retained. The operator control runner is included as `consumer-controls.py`. Original native outputs remain at the paths recorded in the reports; these capsules do not contain every executable.

Fresh transport calls, current host calls, current guest observations, prerequisite executions and zero-execution saved replays are kept separate. No failed Binutils 2.46 attempt or historical release count is added to the successful fresh observations.

The original five-object SET graph is qualified only for the recorded normal PC/Q35 cases. Physical task authentication, asynchronous/migration exclusion, interrupted or nested entry, atomic multiword publication, failed-owner recovery, full Linux SET semantics and default syscall 158 integration remain outside this result. `runtime_qualified=false` and whole-Linux `HOLD` are preserved.
