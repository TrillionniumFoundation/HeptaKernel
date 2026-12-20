# Whole-candidate build-patch identity repair

Source commit `8d372bb1d7ef55516283174f5ca302fe816e8c41` is based on the
published integration `08d57414db984fce69e5bd028c38cb8b01abc1bd`.

The old candidate inventory excluded all `docs/` paths. The production
`build_hia_vfs_preadv2.provider_binding()` reads and compares the complete
19,719-byte `docs/patches/native-vfs-preadv2-owner.patch`; the RWF provider
builder also records it as a source input. The v2 candidate inventory now
includes `docs/patches/`. Original ledger declarations, patch bytes, compiler
locks, runtime sources, and historical receipts remain unchanged.

Actual local checks:

| Check | Result |
| --- | --- |
| Complete closure regression suite | PASS, exit 0, 81.225 s; 12 malformed manifests, 29 candidate-binding controls, one false-completion refusal |
| Current closure check | Expected HOLD, exit 2, 5.894 s; 17 gates, 422 syscall rows, 347 source-family obligations remain pending |
| Candidate inventory | PASS, exit 0, 2.327 s; v2, 2,741 files, including the unchanged production patch |
| Actual provider source binding | PASS; complete patch comparison and membership in RWF source paths |
| Published ledger evidence readback | PASS; all 134 distinct JSON files, 3,684,815 bytes, all declared hashes match |

The two added controls cover a changed build patch and a historical v1
candidate receipt. They run in an isolated synthetic repository and provide
no kernel execution credit. The actual provider source-binding check runs the
unchanged production binding function but invokes no compiler or native entry.

The candidate has 439 HIA sources and 43 explicitly enumerated non-HIA target
sources. Its v2 source digest is
`f7fe439d5730b927e148fca00ab49ca45f348cd2b53d6eaa5f0f1ca3c3f3d6fd`.
Neither the source count nor the digest establishes Linux compatibility.

The isolated sparse checkout omits 115 of the declared evidence paths. Its
original missing-file diagnostics are preserved. All 134 distinct referenced
files were independently read from the exact published Git blobs and matched
their declared hashes; sparse checkout absence is not missing repository
evidence. The initial audit is separately bound to `2ab795e`.

`complete-local-evidence.tar.gz` preserves all 15 local reports and command
outputs; `manifest.json` records each member identity. Every member was
reread and byte-compared after writing. Reports retain their actual source
identities and original diagnostics. No HIA compiler, native subject, or guest
execution occurred. Full Linux acceptance remains `HOLD`.
