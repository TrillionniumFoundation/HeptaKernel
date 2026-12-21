# Original CLOEXEC caller target: R6

The original `test-disk-init-ioctl-cloexec-caller` Make target completed on ai395 with exit code zero in job `1a299e13034-d253-519d`. Its original runtime prerequisite, fixed qualified Linux reference, 3,495-file source freeze and final input rereads remained active. This is an ordinary native caller qualification; it starts no guest and executes no privileged host instruction.

## Observed result

| Observation | Count |
| --- | ---: |
| Native caller entries | 734 |
| Real owner calls | 668 |
| Controlled import calls | 26 |
| Retained FIONREAD calls | 12 |
| Successful CLOEXEC calls | 430 |
| EBADF returns | 116 |
| ENOTTY returns | 100 |
| Internal EIO returns | 10 |
| Complete root bytes compared during execution | 93,317,824 |
| Source inputs retained by the caller | 360 |
| Distinct complete root blobs | 860 |
| Logical bytes in the retained root blobs | 64,700,128 |
| Guest executions / privileged host calls | 0 / 0 |

The categories above retain the original report's counting rules; they are not additional guest executions. The 734-line saved trace, every compressed root blob, and all source copies are included. Packaging separately reread every compressed blob, its complete decompressed bytes, all 360 source inputs, tool identities and the trace identity. It added no execution credit.

The original caller report is 570,658 bytes with SHA-256 `89b4c622c789a3384d846e7951a383573323438518b7c16b616b8add744490e3`. The runtime image remains `36f0c7f7ac0546b8c213d8d3b20f6f93cdc05c36a3c3e69c71e58ef07000b181`. The qualified Linux reference is the fresh R5 reference with report SHA-256 `a52471963ad40bbf1b2b24657022d358492023766ba344c8806d9224397993d5`.

## Complete caller evidence

`complete-evidence.tar.xz` contains all original caller outputs, its source copies, all root blobs, trace, Make command/receipt/stdout/stderr, the three original native component reports and the original object bytes reachable from those reports. Its `MEMBERS.json` records each original path, size, mode and SHA-256. All archive members were read back and compared with the original files.

- Archive: 1,462,348 bytes, SHA-256 `568fd5888393a091146c7de813fd37f95a4150dfb435a6c06c84317bb3d74a67`.
- Members including the inventory: 1,247.
- Complete uncompressed member bytes: 10,667,830.
- The full historical native runtime, compiler environment and Linux reference artifacts remain external dependencies. The archive does not claim to contain those entire environments.

## Integration status

[source-attributed-progress.json](source-attributed-progress.json) records 80 of 82 completed targets against the same native image, with each report's source domain retained. All 80 passing report bytes were checked when updating the ledger. This is not a single-current-source 82-target qualification.

Owned-path runtime and ioctl CLOEXEC runtime remain pending. Their original interrupted reports remain FAIL, even though they contain four and eight completed case reports respectively. This caller result does not convert those interrupted Make commands into successful commands.

After R6 completed, a separate original full verifier found missing nested historical runtime report files. Exact dependency recovery and separate saved-evidence completion remain required for those pending guest targets. The historical R6 success and current dependency availability are recorded separately. Full Linux acceptance remains **HOLD**.
