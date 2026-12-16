# Incomplete runtime90 matrix

[Run 49736201799](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49736201799), source `068ec270939582ff3b9f6df1490dcb306796dc99`, ended cancelled. The main matrix step was cancelled; the separate positional-provider and final-receipt steps were skipped. This run does not qualify the complete runtime90 matrix or a main promotion.

The last requested target, `test-disk-init-ioctl-cloexec-runtime`, started at 09:33:12 UTC. Cancellation appears at 09:35:38.987 UTC, approximately 180 minutes after the job's 06:35:38 UTC start. This matches the configured 180-minute job budget. Budget exhaustion is inferred from those timestamps and the workflow; the decoded log itself reports only cancellation. The preceding caller campaign emitted PASS with 734 caller entries. The final guest campaign did not emit completion and the coordinated receipt is absent.

The budget repair changes the job limit to 240 minutes while preserving all 82 ordered targets, arguments and final receipt checks. It changes no native source, compiler lock, stack policy or acceptance threshold. A fresh complete run remains required.

Original decoded logs, source workflow, run/job metadata, artifact metadata and the readback are retained here. Uploaded archives were not downloaded or replayed by this readback. Earlier focused runtime90 qualification remains separately attributed and cannot replace the missing complete matrix result. Full Linux acceptance remains HOLD.
