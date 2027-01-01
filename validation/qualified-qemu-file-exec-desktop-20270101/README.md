# Complete original file-exec CI routes on desktop

This campaign executes the unchanged file-exec Make routes from commit
`f566310237b33cd01d6ddc125eb9d18bac403430` in the independent worktree
`/home/qian-qi/heptakernel-fdf862-fileexec-work`. Both original Make commands
completed with exit code 0. The source worktree was clean before and after
execution. No compiler lock or acceptance predicate was changed, and no
additional minimal QEMU smoke campaign is counted here.

This is a desktop result using Python **3.12.3**. The GitHub workflow requests
Python **3.14**. This archive does not claim to execute that hosted job and does
not change the earlier module-isolation evidence's hosted `UNEXECUTED` label.

## Actual observations

| Original route | Actual result |
| --- | --- |
| `test-vfs-exec-image-native` | 1,685 native checks; two compiled component objects; both read-only protected requests/state checks |
| Ordinary file-exec regression, included by paging-mode target | 18 QEMU runs: nine scenarios on PC and Q35, including eight expected semantic-control rejections |
| Paging-mode current/historical comparison | 16 QEMU runs: four modes, two complete subjects, PC and Q35; four historical wrong-mode publications and four current refusal-then-successful-retry runs |
| `test-guest-open-otrunc-native-entry` | 22 QEMU runs: eleven scenarios on PC and Q35, including twenty expected semantic-control rejections |
| Linux file-exec oracle | Actual `execve` of the same 3,089-byte ELF; 23/23 matching raw prefix calls; program exit 0 |
| Linux O_TRUNC oracle | 89/89 matching raw syscall calls, with full recorded cursor, CLOEXEC and canonical-state observations |

The total is **56 actual QEMU runs**, including expected negative outcomes.
The ordinary file-exec images bind 39 native objects each; O_TRUNC images bind
35 and contain 89 genuine syscall sites. The original report still records
`all_target_code_hia: false` and `full_linux_acceptance: HOLD`. Bootstrap,
capture/return, fixture orchestration and independent observers retain their
recorded assembly scope.

## Exact execution and tool identities

The full argv arrays, working directory and environment overrides are in
`commands.json`; their raw streams are `command-1.stdout.log`,
`command-1.stderr.log`, `command-2.stdout.log` and
`command-2.stderr.log`. The two stderr files are empty. The first Make command
took 59.3012912273407 seconds and the second 37.86019968986511 seconds.
`command-results.json`, `completion.json` and the authoritative
`process-receipt.json` preserve the exit results and source identity.
The durable campaign job was `1a2d0d87527-5600-3f8`.

The original route is:

```sh
make -f Makefile -f tools/vfs_exec_paging_mode.mk \
  HEPTA_COMPILER=/home/qian-qi/heptakernel-0095-work/production-baseline/toolchains/profiles/core/native-compiler-rebuilt-2 \
  HEPTA_KERNEL_COMPILER_DIR=/home/qian-qi/heptakernel-0095-work/production-baseline/toolchains/profiles/kernel \
  QEMU=/home/qian-qi/heptakernel-fdf862-qemu/isolated-r3/run-qemu \
  QEMU_BINARY=/home/qian-qi/heptakernel-fdf862-qemu/runtime/usr/bin/qemu-system-x86_64 \
  test-vfs-exec-image-native test-guest-file-exec-paging-mode
make \
  HEPTA_COMPILER=/home/qian-qi/heptakernel-0095-work/production-baseline/toolchains/profiles/core/native-compiler-rebuilt-2 \
  HEPTA_KERNEL_COMPILER_DIR=/home/qian-qi/heptakernel-0095-work/production-baseline/toolchains/profiles/kernel \
  QEMU=/home/qian-qi/heptakernel-fdf862-qemu/isolated-r3/run-qemu \
  QEMU_BINARY=/home/qian-qi/heptakernel-fdf862-qemu/runtime/usr/bin/qemu-system-x86_64 \
  test-guest-open-otrunc-native-entry
```

The repository's original kernel compiler validator passed for the complete
candidate, all three compiler generations, B1/B2/B3 images and the qualification
report. The core executable is the locked `87c247e4…ed54` binary. The underlying
QEMU ELF remains the locked `d3c1a558…fe067` binary. The isolation helper bound
into the launcher is byte-identical to the helper in the tested source commit.

## Preserved evidence and readback

`raw-evidence.tar.xz` contains 5,224 regular files totaling 162,852,074
uncompressed file bytes:

- All 887 build products (82,078,470 bytes), including native objects, generated
  assembly/HIA inputs, linked guest images, raw observations, serial logs,
  traces and complete actual reports.
- Captured source/fixture files and Python/Make support files.
- The core compiler and complete locked kernel compiler qualification files.
- The original QEMU runtime manifest, original and isolated launchers, isolation
  report and exact bound helper source.
- Campaign commands, original streams, preflight, completion and process receipt.

The compressed archive is 9,520,964 bytes, SHA-256
`1a68169e3c14667b48895dd88d3fec7f9bb22d7c983eedda71f6bd0267204147`.
`manifest.json` records every archived member's bytes, mode and hash.
`archive-readback.json` records the complete successful byte/mode readback.
The full captured QEMU runtime remains separately preserved at
`/home/qian-qi/heptakernel-fdf862-qemu/runtime`; it is not duplicated in this
archive. Its manifest and executed binary identity are preserved here.

The six complete principal reports are also exposed under `reports/` for review.
Run this saved-result check from the repository:

```sh
python3 -I -S -B validation/qualified-qemu-file-exec-desktop-20270101/verify.py
```

It reads every archive member, reconciles bytes and modes, binds the original
reports and toolchain records, and checks the recorded case matrices and Linux
oracle results. It executes no compiler, QEMU or target code. Its actual output
is retained in `verify.stdout.json` with empty `verify.stderr.log`.
