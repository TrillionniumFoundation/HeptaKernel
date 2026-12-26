# Interrupted disk-init file sequence campaign

The first 5,227 PC/Q35 pairs of this run finished before a host restart.
The last durable pair covers seed 6331 at 18,623.674 seconds. The next
attempt has no complete receipt. The requested duration was 145,800
seconds. This run remains interrupted regardless of the outcome of
subsequent independent runs.

The compressed archive preserves the exact flushed JSON lines in order.
Each record binds the kernel image, disk image, expected 4 KiB result
page, syscall count, both QMP request counts and elapsed time. The source
runner issued 41 calls per guest and checked each guest against Linux
and against a replay before saving the pair. The archive retains digests only. The command below checks the journal and regenerates
every disk and expected Linux page. It performs no new guest boots.

```bash
python3 -ISB tests/test_disk_init_interrupted_sequences.py --linux-volume "$LINUX_VOLUME" --workers 3
```

Use a writable Linux filesystem supporting the workload's range and copy
operations. The interrupted record cannot satisfy a continuous duration
gate or general Linux acceptance.
