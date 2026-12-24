# Native copied CFS slack threshold and intent values

Ordinary userspace pure value projection of original Linux
`runtime_refresh_within` and `start_cfs_slack_bandwidth` using explicit
copied timer callback/remaining/slack flags. No live timer, clock, scheduler,
task, lock or hardware operation is implemented. The original C test adapter
supplies callback/remaining values and records a local numeric request only.

Input 32 LE bytes: supplied callback-running bool, signed remaining bit
pattern, copied slack-started bool, arbitrary min-expire u64 bit pattern.
Flags 0/1 only. Output 40 LE bytes: arbitrary threshold result, original
near-boundary result (7 ms), copied resulting started, intent flag, numeric
requested delay (5 ms on intent and 0 otherwise). The original signed cast
of threshold and strict less-than comparison, callback precedence and
existing-started path are preserved, including equality.

Replay:
```sh
python3 tests/test_linux_sched_cfs_slack_values_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/cfs-slack --fair-original /path/fair --lag-original /path/lag
```

8,676 original C O0/O2/UBSan/HIA/model comparisons, 6,595 near-boundary,
1,028 copied timer intents, four domain and 70 shape refusals, five compiled
mutations, byte-identical cold objects. No actual timer or production adoption.
