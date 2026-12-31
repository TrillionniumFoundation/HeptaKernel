# Original 109-case execution: recovered terminal output

This checkpoint recovers the original durable job `1a2cc217477-13a23-4820` by read-only process-status and process-read calls. No test was launched or repeated for this recovery.

The original process is `succeeded`, exit 0, not timed out, with complete durable untruncated logs: 23,734 stdout bytes and 0 stderr bytes. Two byte-cursor reads cover stdout [0,16384) and [16384,23734) exactly; their hexadecimal payloads and text were compared byte for byte. Every fixed-case status was compared to its original decimal expected value as a string, preserving unsigned 64-bit values.

The original output contains 104 fixed-source cases and 5 detected source-weakening controls, 109 total. Maximum recorded interpreter instructions are 16,277,891. The positive case reads all 122,880 current context bytes on the same actual caller allocation. The original summary reports zero writes, all loans ended, 10 original PMM fixture calls, no PMM calls by the gate, and no native subject, guest, physical-frame or hardware-publication execution. The privileged prepare boundary remains a model.

The original complete before/after payloads are reported by that job. This log checkpoint does not yet assert that those payloads have been independently recovered or archived; their read-only recovery is separate. Existing historical UNKNOWN records remain historical observations, superseded for terminal process status by these original durable records.

The linked graph and original handoff remain separate evidence. Live PMM provenance/exclusion and default runtime adoption are not established by these source-data checks.
