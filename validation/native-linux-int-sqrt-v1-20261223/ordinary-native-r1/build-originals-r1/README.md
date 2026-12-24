# Public build-evidence projection

This directory is a privacy-filtered view of the captured integer-square-root build evidence. It is not a complete public copy of the original operational records.

The original capture recorded 28 artifacts, 710,278 bytes, and 36 fixed-version read pages. Safe binary and pure-output artifacts retain their exact original bytes. Reports and inspection source files are explicitly labelled projections. Capture capsules and issued requests expose only original identities and an opaque private-retention reference.

The complete original bytes, including all original page payloads, remain in a verified private byte container. The adjacent privacy mapping records each original byte length, SHA-256, Git identity and mode, together with its exact private-container slice. No process, compiler, decoder, gate, library load, native call, or earlier test was rerun during this projection.

This note replaces the public-availability wording of the original README. Its original bytes are retained privately; this note is not that original document.

Original README identity:

```json
{
  "bytes": 3956,
  "sha256": "438d2bfcce94f5d7c0065243f84890954975229aaa2c489e2c96282f911b95a6",
  "git_blob": "9b94ab3ff3f133146b6bf0d8f86f9602084fc8c9",
  "mode": 420,
  "git_mode": "100644"
}
```

Opaque private retention:

```json
{
  "retention_set": "int-sqrt-ordinary-private-originals-r1",
  "record_id": "9b94ab3ff3f133146b6bf0d8f86f9602084fc8c9",
  "container_sha256": "e6b96f49ee955b09f33734cbe5e4c73983ea28816c2a749b705005f6b45271ca",
  "offset": 2573599,
  "length": 3956,
  "private_index_sha256": "8b4eebc9f3e01e908bcbe7ef53e3c08d232cb3f97c2fa11a9b42cd813a220782",
  "storage_mode": 384,
  "server_complete_sha256_verified": true
}
```
