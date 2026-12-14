# Observed normal Linux wait4 reference

Source candidate: `fe54bacb2de6050126c0e4709b8a2bcd6877cf1f`.
The exact two executing source files are bound in report.json. Documentation
was added after execution; no clean worktree during execution is claimed.

The local campaign completed 64 fixtures per execution. Each fixture creates
one pipe-blocked child, observes live-child WNOHANG, releases that child,
observes normal exit through blocking wait4, and observes ECHILD after reaping.
The complete status destinations and all allocated guards are checked.

Pinned Linux 7.3.4 PC/Q35 together: 128 actual fork calls, 384 actual wait4
calls, and 128 normal child terminations observed. Host Linux 6.18.64 is a
separate campaign: 64 forks and 192 wait4 calls. All three campaigns retain
their original raw records. Saved-record replay adds zero execution credit.
This reference has zero HIA calls and zero HeptaKernel guest executions.
Default lifecycle/wait4 qualification stays false; full acceptance remains HOLD.

`report.json` is the unchanged 119824-byte run report, SHA256
`5b6d9a70e6975d4404c5aaa42cd1239f420dbe6ea35a2f011478b1697b024bc3`.
`artifact-manifest.json` identifies the original 33 run artifacts.
`complete-evidence.tar.gz` contains all 35 run files plus the prerequisite
Linux build report: 36 members, all re-read against original SHA256/length.
Archive: 79044 bytes, SHA256
`9129ff4c051af649de1e3cb727aa0af47cc96925be848f40120d80dd24eab28b`.
The large Linux and emulator distributions remain externally identified inputs.

This is a completed local Linux reference campaign, not a CI execution or a
HIA event-owner comparison. Process groups, signals, WNOWAIT, waitid, rusage,
PID reuse and actual HeptaKernel scheduling/resource teardown remain open.
