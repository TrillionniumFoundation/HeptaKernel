# Native shared-OFD lseek evidence

The source snapshot hashes and test totals are in `checkpoint.json`.
`native-report.json.gz` includes the original machine-object identities, 1,739
native checks, five rejected HIA mutants, and 192 raw Linux lseek observations.

`guest-build-report.json.gz` binds all 31 native objects in each of six images.
`guest-report.json` records all twelve PC/Q35 runs. `linux-oracle.json.gz`
contains the separate 53-call Linux comparison, including all 28 lseek calls.
Exact serial output is in `guest-logs.json`; `cpu-traces.json.gz` preserves the
corresponding CPU traces. Negative controls have explicit failure observations
and are not counted as successful kernel workloads.

The four regression reports retain the existing open-owner and positional-owner
native and guest suites: 1,247 native checks and 58 PC/Q35 runs. Reports are from
this working source snapshot based on the recorded parent commit. The source
hashes, rather than a claim about a later remote branch head, identify it.

The original two-inode, eight-descriptor, 4096-byte-backing fixture and explicit
assembly privilege/observation bridges remain. Full Linux acceptance stays HOLD.
