# Interrupted owned-path evidence preservation

This capsule preserves all four completed PC/Q35 c/d cases from durable job `1a299bf06b3-d253-4e4a`. The job was cancelled externally with exit -15 and `timed_out=false`; its final original verifier did not complete. The original top-level report remains `FAIL`, and no whole-campaign qualification is claimed. The case reports contain 122 historical completed returns. Preservation ran zero new guest boots and zero native calls.

`complete-interrupted-path-artifacts.tar.xz` contains all saved campaign files, its unchanged observer binding, the minimal published interruption record, and the three exact observer source files. All 1,261 regular archive members (88,675,834 bytes) were streamed back and compared to `artifact-members.json`; every original file was then reread. The archive does not modify old reports or recover qualification from case status alone.

At preservation time the retained native `frame-main43056/runtime-r1/report.json` was missing. Its expected identity is recorded in `summary.json`. The native guest image was still present and matched SHA-256 `36f0c7f7ac0546b8c213d8d3b20f6f93cdc05c36a3c3e69c71e58ef07000b181`. The external complete native artifact closure remains required before any saved-evidence completion can pass the original verifiers.

The source and launch/cancellation identities belong to the original, separately preserved source domains. This capsule is preservation evidence, not a new Make target pass, boot run, or full Linux compatibility result.
