# Exact original 936 author stderr: read-only CI PASS

This directory preserves [run 49437559405](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49437559405), [job 152178363562](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49437559405/job/152178363562), at diagnostic source `1a4dd61cf14d4de9ea7da4c4f5ada883b1e50455`. All diagnostic steps succeeded. The original 936 compile-only job remains failed.

## What was actually read

The diagnostic fetched only the fixed original run/job/artifact routes, verified the complete 2,032,526-byte original ZIP SHA256 `b9691263f580c9ab3970d0780ef3653e9dc28c29a3fc1ef9148ac61ecb3c6bb4`, and CRC/hash-read all 61 original members. Fifteen selected original members were retained and reread, including exact stderr/stdout/command, failed compiled report, Core bootstrap and both saved/uploaded copies of five original source inputs. The repository token was not forwarded to the signed artifact URL.

The original stderr is exactly 2,262 bytes, SHA256 `77293b69b6440c5b263a3655fac4f3e9419d20bc0c10d8a0620cb2620bd766b1`. Its final line is:

```text
hepta.hia_program.HIAProgramRejected: E_HIA_TYPE: compare.ne: operand types must match ('equality', '=0')
```

The traceback passes through the first author call, `scalar.build_document`, the unchanged `compact_authoring_cfg`, and the fixed HIA program verifier. It does not reach a gate source compilation or stack measurement. The exact stderr and original command/failed report are preserved here. Original C and required stack bytes remain null.

All eight relevant current diagnostic/original source inputs were independently fetched from the successful source commit and compared with the receipt's byte counts, SHA256 values and Git blob identities. The reader's complete 25-file output manifest and selected-member identities remain in `ci-receipt.json`. The original member inventory and full original ZIP remain inside the new retained artifact.

## Original identities and limits

The complete successful diagnostic job log is 72,030 bytes, SHA256 `68d639a2f2e215c6297881931249dcc64d64c8a4a141f3e718f81785f8523ea7`. Its exact printed JSON receipt is 23,767 bytes, SHA256 `0c58b5c9e87f78d91c34cd6ec9a1fb7003629d1cc8937f9ecd6a21f076f6d7e2`. Only log timestamps are removed while extracting the receipt and original stderr; both exact extracted byte identities are checked.

[Artifact 16830819466](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49437559405/artifacts/16830819466) is 2,095,324 bytes, SHA256 `633377b7ac1739b31b5248ff5acb98c43463c031d46627af2d7c8f310911cd42`. The upload log and API agree. It contains the complete original ZIP and every data-readback output. This evidence collector did not separately download and rehash that new outer ZIP; the original ZIP/member verification was performed by the recorded diagnostic CI.

There were zero new author, compiler, disassembler, gate, provider or guest invocations in this diagnostic. The separately triggered ordinary producer run 49437559359 is not part of this diagnostic and supplies no credit here. No artifact program was imported, loaded or executed. This PASS establishes data recovery and identity verification, not a gate fix, stack qualification, mixed graph admission, runtime/default158 or full Linux acceptance.

The later private-helper type correction requires its own fresh compile-only result. It cannot borrow this read-only PASS. All compiler limits and the 65,536-byte, three-times-plus-4096 stack policy remain unchanged.
