# Complete frame evidence and recovery locations

The final 2026-12-22 ordinary-frame host campaign has a complete, untruncated
evidence archive. Its exact filename is `HeptaKernel_Root_Stat_Frame_Evidence_20261222_6caa.tar.xz`,
its size is **37,833,892 bytes**, and its SHA-256 is:

```text
0b54499c02a5484976aec0002487b381b228b904c5d2a03842cf40746d674d3a
```

[archive-index.json](archive-index.json) records the complete archive identity,
three recovery locations, the remote version used for transfer, the embedded
manifest and trace identities, and the original independent readback. Two
complete copies on the primary host were checked against the original remote
archive's full SHA-256. The second local copy was published atomically only
after its entire contents matched.

## Storage status

**The archive has not been uploaded to Library.** A separate upload in the
same account returned `library_storage_limit_exceeded`, with approximately
101 KB remaining. This archive needs 37,833,892 bytes. No Library upload was
attempted for this archive, no failed save is represented as a success, and no
existing Library files were removed. There is no Library file ID or version
for this package.

The complete files are currently located at:

| Host | Absolute path |
| --- | --- |
| Primary | `/heptakernel-frame-evidence-6caa-upload/HeptaKernel_Root_Stat_Frame_Evidence_20261222_6caa.tar.xz` |
| Primary backup | `/workspace/scratch/6caa50edc224/frame_evidence_20261222_6caa/HeptaKernel_Root_Stat_Frame_Evidence_20261222_6caa.tar.xz` |
| ai395 | `/home/qq/HeptaKernel-work-20261222-6caa/HeptaKernel_Root_Stat_Frame_Evidence_20261222_6caa.tar.xz` |

These are recovery locations, not a guarantee of indefinite host retention.
Recheck the full size and SHA-256 before using or copying the file. The small
repository index does not substitute for the complete archive.

## Contents and replay

The archive has 1,183 regular members and no symlinks. Its manifest binds
1,182 payload files totaling 97,520,453 bytes. It contains all 26 native graph
outputs, legacy-control objects and libraries, captured author and oracle
sources, complete compiler qualifications, the core compiler, bound linker
and symbol tools, unchanged original reports, durable execution receipts, and
the losslessly compressed full trace.

The original independent extraction and saved replay passed. Its receipt is
[archive-readback.json](archive-readback.json); the measured campaign is
summarized in [summary.json](summary.json). After copying and checking the
archive, extract it into a fresh directory and run from that directory:

```sh
python3 -I -S -B replay.py --bundle .
```

Allow approximately 350 MB for extraction and the reconstructed original gzip
trace. Replay verifies every archived file, reconstructs the original gzip
byte for byte, and invokes the unchanged graph and host verifiers. The
recorded gzip encoder uses zlib 1.3.1; another encoder version can fail the
compressed-byte identity check. Only declared filesystem paths are relocated
in memory. Native loading, subprocess execution, and reads from the original
workspace are prohibited during replay.

The trace contains all 7,108 candidate calls and six legacy-control calls.
It records 127,788,416 compared root bytes and 2,731,776 actual canary bytes.
No earlier campaign is added to those totals. Saved replay adds zero native
calls and zero guest executions.

This evidence qualifies the 26-object host component. It retains
`runtime_integrated=false`, `actual_runtime_graph=false`,
`guest_executions=0`, `privileged_executions=0`, and
`full_linux_acceptance="HOLD"`. A later runtime integration has its own
source, image, transport, and guest evidence.

