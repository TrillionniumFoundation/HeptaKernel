# Linked copied CFS slack return and conditional timer-intent chain

Two independently qualified native HIA providers are linked into one ordinary
userspace ELF. Actual copied slack-return output gates conditional invocation
of the supplied timer-threshold projection. The original Linux return and
slack functions are run together in one exact-body C adapter with copied
structures and explicit supplied timer status/remaining; the actual timer
action is represented only by a local counter and requested delay. No actual
timer, clock, lock, sysctl, task, group, privilege or scheduler operation.

The independent Python model compares all return values, local timer intent
and copied started/delay outputs. On domain rejection no final result is
returned. Two cold shared ELF binaries must match byte-for-byte; providers
must match prior source/object receipts.

Replay:
```sh
python3 tests/test_linux_sched_cfs_slack_chain_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/cfs-slack-chain --fair-original /path/fair --lag-original /path/lag
```

8,193 accepted copied input chains against original C O0/O2/UBSan,
3,901 return intents of which 596 produce a local timer intent,
two domain/stage refusals, two compiled linked mutations, three missing/wrong
provider controls, exact cold ELF match. No production adoption.
