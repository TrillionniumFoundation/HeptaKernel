# Full User-view/NONBLOCK v1 source release

The additive full bridge, fixed 103-object image and final PC/Q35 matrix pass.
This directory publishes the source-release manifest and the complete independent
saved review. The final matrix contains 14 actual boots: eight target boots
(including two declared refusal controls) and six matched original101 boots.
There are 232 positive target syscall entries, 228 completed returns and four
real terminal FD/OFD cleanups. Full Linux acceptance remains HOLD.

## Available in this source commit

- `release.json`: source and retained report identities, exact counts and scope.
- `independent-review.json`: the complete 80-mutation independent saved review.
- `independent-review-raw.tar.xz`: all 23 review files, including its script,
  expected snapshots, input inventory and durable stdout/stderr logs.

The 56,304,520-byte primary raw capsule is sealed on ai395 at
`/home/qq/heptakernel-637657-usercopy-nonblock-v1/publication-raw-r1/raw-records.tar.xz`.
Its SHA256 is `fc6879a9f6a9a3c932bf77902466660e4f915f82885a5490ed629649f80993ec`.
Its GitHub chunk transfer is in progress. This commit does not yet contain
all primary raw data; a separate additive evidence commit will complete it.
No partial chunk is presented as a complete archive.

## Replay on the retained qualified host

From `/home/qq/heptakernel-637657-usercopy-nonblock-v1/source`:

```sh
TMPDIR=/home/qq/heptakernel-637657-usercopy-nonblock-v1/tmp \
python3 -I -S tests/test_guest_disk_init_usercopy_nonblock_v1.py \
  --verify-report /home/qq/heptakernel-637657-usercopy-nonblock-v1/guest-full-r2/report.json
```

Or select the strict full-matrix Make gate:

```sh
TMPDIR=/home/qq/heptakernel-637657-usercopy-nonblock-v1/tmp \
make -f tools/disk_init_usercopy_nonblock_v1.mk \
  verify-disk-init-usercopy-nonblock-v1-saved \
  UCNB_V1_GUEST_REPORT=/home/qq/heptakernel-637657-usercopy-nonblock-v1/guest-full-r2/report.json
```

Saved replay performs no new guest, compiler or native subject execution.
It requires the retained qualified tool identities and original path bindings;
an arbitrary checkout alone does not provide that runtime environment.
Use an isolated staging directory when inspecting the review tar: its regular
relative member names preserve their recorded absolute paths with the first
slash removed. Do not extract over unrelated files.

The full behavior, source-preservation and remaining paired integration contract
are documented in `docs/native-disk-init-usercopy-nonblock-v1.md`.
