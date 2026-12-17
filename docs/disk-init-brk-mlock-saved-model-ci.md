# Completed independent mlock data audit in CI

[Run 49958890852](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49958890852)
completed successfully at exact source `e9501649e56c56231683d8ae67598666aa215694`.
Its one job, `153988920149`, selected Python 3.12.16 and ran the unchanged
`d3221026b94350dc324115cfa51ac60d59318691` reviewer once against the archived
2,474-case campaign. The original HIA campaign was not rerun.

The original CI report is Git blob `f43f09c0a7a2706d14f2d0a2e47ee57a737cb674`,
25,491 bytes, SHA256
`3d88c181afe349c6abc197c16c51db4770234f4e1a9644d3df2373bf5a919c44`.
It records PASS with no blocking findings. Every result field equals the
previous successful local review except the input-file paths and restoration
root. The original source fingerprints, finite fixtures, integer expectations,
complete input bytes, saved observations and operation counts are unchanged.

## Original evidence

The GitHub artifact `17071928445` is 3,442,291 bytes with SHA256
`bd0f4d31dd3f6a5bc522afe29076373790fc8558553ac1d6b085cdfd85107488`.
The complete downloaded ZIP matches that API digest. All 40 regular members
were read and compared byte for byte with retained local copies. The fixed
31 restored input files match their original identities.

All six files exported through the original job log were reconstructed from
every ordered base64 part and matched their ZIP members exactly: the review,
stdout, stderr, restoration, invocation and runner result. The child returned
zero with empty stderr. Its command, original reviewer and launcher source
identities are preserved without JSON reserialization.

The [retained evidence](../validation/brk-mlock-admission-source-model-8180/ci-pass-49958890852/)
includes the complete job log, API response, raw results, readback records and
nine canonical base64 parts preserving the whole original ZIP. This keeps the
original archive recoverable independently of Actions artifact expiry.

## Attribution

This is a second successful independent **data audit** of the same saved
2,474 cases. It adds no new HIA interpreter case, compiler call, linked-subject
entry, provider execution, library load or guest run. The local byte sealing
also starts no subprocess.

The [first Python 3.11 attempt](disk-init-brk-mlock-saved-model-review.md)
remains preserved as a failure at the unchanged AST fingerprint gate. The
workflow fix changed only the explicit Python version and its step label.
Neither the original source campaign nor its historical manifest was edited.

Full Linux acceptance remains HOLD. These results establish integrity and
independent consistency of the recorded source campaign; active task/MM
authority and physical or architectural runtime behavior require their own
evidence.
