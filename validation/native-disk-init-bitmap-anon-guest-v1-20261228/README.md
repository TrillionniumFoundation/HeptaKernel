# Complete cold-to-anonymous bitmap guest evidence

The [lifecycle description](../../docs/native-disk-init-bitmap-anon-guest-v1.md)
connects the measured transitions, machine-code binding and remaining runtime
integration work.

| Original executed evidence | Result |
| --- | ---: |
| PC/Q35 guests at 8, 16, 32 and 64 MiB | 8 |
| Complete lifecycle cases | 6 |
| Low-memory refusal cases | 2 |
| Native entry records | 64 |
| Anonymous syscall-entry records | 36 |
| Complete page records | 192 |
| Complete page bytes | 786,432 |
| Rejected changed semantic traces | 178 |
| Native objects bound to the image | 18 |

`complete-guest-evidence.tar.xz` contains **1,506 verified regular-file members**,
including both original and reproducible build trees, both original execution
directories, complete raw/compressed observations, source snapshots and later
semantic readbacks. It is 2,103,744 bytes with SHA-256
`8ed70d265ddc43986f9bb2b1582a2c9b614dadad3c17288db277d644775b0292`.
`manifest.json` binds every member to its original byte count and SHA-256.

The original execution report names `bitmap-anon-guest-build-v2/report.json`
with SHA-256
`7fe9380cbcd7d85bb63133343e84750036dabca552a7d63e284f9302d1d253ed`.
The directory suffix identifies the second construction attempt; its trace
protocol and published guest interface are v1. The final build directory is
`bitmap-anon-guest-build-final-v1`. `machine-equivalence.json` shows identical
bytes for all 18 native objects, the observer object, and both final ELF files.
The new build and all readbacks receive zero additional guest-execution credit.

`root-replay.json`, `root-review.json` and `execution-summary.json` retain the
independent root replay, all-member verification and original input identities.
The root also reran the final source check and complete image/stack verifier.
Cold boot private scratch outside the modeled receipt/canonical mirrors remains
explicitly unqualified in the reader output.

After extraction, the frozen reader can replay the original observations:

```sh
python3 -I -S -B \
  /absolute/extracted/bitmap-anon-guest-build-final-v1/inputs/tests/test_disk_init_bitmap_anon_lifecycle_replay_v1.py \
  --build-report /absolute/extracted/bitmap-anon-guest-build-v2/report.json \
  --execution /absolute/extracted/smoke-v2/report.json \
  --execution /absolute/extracted/matrix-v2-remaining/report.json \
  --controls --output /absolute/fresh/guest-replay.json
```

Original absolute names in receipts remain intact; the reader resolves retained
files relative to their report directories. It rejects a partial or duplicated
matrix. QEMU process observations are kept distinct from semantic qualification.
This is a single-BSP CPL0 fixture; default runtime adoption, CPL3 syscall entry,
hardware permission-fault probes and full Linux acceptance remain separate.
