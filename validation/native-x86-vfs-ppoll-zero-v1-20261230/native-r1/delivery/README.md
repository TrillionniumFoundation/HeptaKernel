# ppoll zero-time standalone native evidence: complete byte delivery

This directory completes the first standalone `ppoll` zero-timespec / NULL-signal-mask native campaign retained in the parent directory. The implementation and original native records remain unchanged. This delivery records byte preservation, a fresh byte restoration, and the full remote binary readback; it does not add native execution or production integration.

## Actual completed results

| Stage | Actual result |
| --- | --- |
| HIA build | 17 modules, 51 attempted and completed compiler processes, 17 prelinks; COMPILED |
| Native campaign | 222 HIA attempts and returns: 135 ordinary-side and 87 protected-side; PASS |
| Ordinary-side scope | 110 ordinary vectors, 9 retained observations, 16 incorrect implementations |
| Protected-side scope | 64 original definitions, 5 additional positive cases, 18 raw NULL probes |
| Saved replay | 51 static decoders, 106 rejected saved corruptions; PASS |
| Byte capsule | 793 ordinary files, 32,653,057 logical bytes; PASS |
| Fresh byte restore | All 793 file contents and POSIX modes preserved; PASS |
| Binary upload | One POST, one complete remote byte readback; PASS |

The campaign used independent hand-written expectations and the locked source model. It made zero original C syscall-oracle calls. There were no guest boots, no default-kernel adoption, and no claim of complete Linux `ppoll` behavior. Blocking waits and signal-mask handling outside the declared subset remain unsupported; whole-kernel compatibility remains HOLD.

## Complete archive

`evidence.part-0000.bin` is the sole part and contains the complete xz stream, byte-for-byte identical to the producer's `evidence.tar.xz`:

- Bytes: `1223108`
- SHA-256: `7feead34f6fdd03366d7553c8a50fb471a5d0997658e1eb2e264d5d3905ed42d`
- Git blob: `0dbceb6f2a3bc4e5f1c1d32aef1c427de13dd71b`

`input-spec.json` fixes every allowed original path, byte count, SHA-256, and actual file mode. It includes all 93 frozen sources, all 43 retained qualified-tool files, every declared build/run output, the original reports and audit journal, and explicitly listed preparation/controllers/history records. Overlapping roles are merged only when the full identity agrees. There is no whole-root walk or private runtime sidecar. The three external host executables are retained as exact identities; their executable bodies are not copied into this capsule.

`members.json` records the actual archive members and original-path mapping. `capsule.json` binds the input specification, member list, compressed bytes and part list. `restore-report.json` and `restored-index.json` are the actual outputs of the first fresh restoration. All original absolute paths inside retained reports remain verbatim; byte restoration does not establish relocated native replay.

## Actual byte-only processes

- Pack: `1a2cc08e87a-13a23-450f`, exit 0, complete and durable output.
- Fresh restore: `1a2cc0b0ca2-13a23-4551`, exit 0, complete and durable output.

`operator-receipts.json` preserves both exact launch requests and the original launch, terminal and complete stream responses as JSON strings. It references the previously published seven-stage native operator receipt. No compiler, native target, target-library loader, static decoder or guest was run by this preservation flow.

`pack.py` and `restore.py` are the exact executed controllers. `controller-delta.json` preserves their exact changes from the prior file-only provider, and `independent-controller-review.json` records the source review completed before their first execution. This source review is distinct from the actual pack and restore results.

## Binary transport and remote verification

`binary-transfer-receipts.json` retains all 19 bounded ordinary-file range responses, the immutable-read version, complete local SHA-256/Git identity, the unique blob POST response, and the before/after source-file identity. Each range is at most 65,536 bytes. It also retains the request and identities for the complete remote readback, whose full actual tool response is in `remote-binary-readback-result.json`.

The connector returned line-wrapped Base64. Removing only line-feed separators and decoding it produced exactly the original 1,223,108 bytes; both SHA-256 and Git blob identity matched, and canonical Base64 matched the original assembled host data. No second binary POST was made.

An unreferenced single-file commit, `910cfe4082460e90291819c36f3721495fb4f03a`, served only as a `fetch_file` readback anchor. It changed no refs and is not a replacement for the repository tree. The main publication reuses the verified blob through the separate root-owned publication transaction.

`publication-map.json` lists the exact delivery paths and Git blob identities. Its list excludes its own bytes to avoid a recursive identity; its immutable blob identity is supplied separately in the publication handoff.
