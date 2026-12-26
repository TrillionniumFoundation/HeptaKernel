# Reproduce the disk-init compatibility guest

The opt-in x86-64 image boots a static user program on one processor.
The same linked kernel runs on QEMU PC and Q35. The test driver compares
native HIA frame transitions with host Linux results, boots both boards
and reads back their raw QMP observations. The default kernel selection
is unchanged.

## Rebuild and run

Use an unprivileged x86-64 Linux account with Python 3.11 or newer, GCC,
GNU binutils and writable executable temporary storage. Set HEPTA to a
checkout of [Hepta at the pinned compiler revision](https://github.com/TrillionniumFoundation/Hepta/tree/f33d8da316de8fdf27b504371f1a5310997ff548).
The compiler builder checks the 34 input files listed in
[the manifest](../compatibility/disk-init-compiler-inputs.json).
Run from the HeptaKernel repository root. Choose a fresh output directory
on each invocation.

```sh
python3 -I -S -B tools/run_disk_init_integrated.py \
  --hepta "$HEPTA" --output build/compat --compat
```

The driver restores and verifies the qualified QEMU and native compilers,
rebuilds Boot-call and userviews, links the 104-object image, verifies
[the recorded sessions](../validation/disk-init-compat-20261226/summary.json)
and launches 42 fresh boots. Inspect the resulting build/compat/result.json.
Add `--replay-only` to rebuild and check the saved sessions without launching
new guests. Omitting `--compat` selects the earlier 105-object profile with
20 archived sessions. Object counts reflect different combinations of
providers.

| Suite on the 104-object profile | Fresh boots | Checked result |
|---|---:|---|
| Initialization and refusal paths | 12 | 84 traced HIA calls including low-memory cases |
| Ten process and file workloads | 20 | 462 user calls, 44,159 native frame cases and 4,924 Linux comparisons |
| Twenty selected upstream nolibc expressions in five static programs | 10 | Identical ELF bytes and results on Linux, PC and Q35 |

The recorded 104-object kernel image has SHA-256
`78bc9e38c55d639b55e92f996a2e9ad3273be3ebbf94d613bb1b8a9cd4f9b227`.
An evidence replay reassembles the workload, checks image and command
identities and decodes saved wire records. Only the separate fresh run
contributes new guest observations.

## Replay extended startup profiles

Choose a Linux volume with ZERO_RANGE support and run without DAC override.
The `--linux-volume` flag selects the directory for temporary comparison
files. These commands rebuild the timer compiler. The exec and loader
profiles also rebuild the anonymous memory compiler.

```sh
python3 -I -S -B tools/run_disk_init_integrated.py \
  --hepta "$HEPTA" --output build/snapshot --snapshot --linux-volume .
python3 -I -S -B tools/run_disk_init_integrated.py \
  --hepta "$HEPTA" --output build/exec --exec-profile --linux-volume .
python3 -I -S -B tools/run_disk_init_integrated.py \
  --hepta "$HEPTA" --output build/loader --loader-profile --linux-volume .
```

| Image | Startup boots | Workload boots | nolibc boots | Workload calls | Native frames | Linux comparisons |
|---|---:|---:|---:|---:|---:|---:|
| [Snapshot, 107 objects](../validation/disk-init-snapshot-20261226/summary.json) | 14 | 30 | 10 | 718 | 70,636 | 11,438 |
| [Exec, 110 objects](../validation/disk-init-exec-20261226/summary.json) | 16 | 36 | 10 | 916 | 90,679 | 18,189 |
| [Loader, 110 objects](../validation/disk-init-loader-20261226/summary.json) | 16 | 50 | 18 | 1,346 | 125,994 | 24,725 |

Each row covers both boards. The exec profile adds an explicit missing-init
case, checks 274 native calls during startup and retains the short disk and
low memory refusal cases. Its workload includes openat2, mode changes, poll
and select on resident files. Waiting for readiness and replacing a live
process image are outside this profile.

The loader image uses the tagged stop path, native user context initialization
and native transfer of the context request during loader alias retirement.
The observer is omitted. The 318 traced calls cover initialization and refusal
paths. The additional file workloads check inode lifetime, creation, capacity,
advisory locking and [synchronous signals](disk-init-signals.md).
The image has SHA-256
`233bfa99903e37d82d4e0ddcd29e817fce42d1204d27066e4d433c066d8bf75b`.

The loader suite uses nine separately assembled static programs for
36 extracted nolibc expressions. The four IO programs use regular files
as descriptors zero and one. Their setup requests a common argument page
with MAP_FIXED_NOREPLACE for Linux. The guest already maps the page.
This setup does not test mmap semantics. The upstream kill_CONT
expression sends signal zero. It provides no SIGCONT delivery coverage.

To verify both excerpts against the pinned source, set LINUX to a checkout
at [the baseline](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d)
and run after the fresh loader suite

```sh
B=build/loader
for suite in selected io; do
  set --
  if test "$suite" = io; then set -- --io; fi
  python3 -I -S -B tests/test_disk_init_nolibc_cases.py \
    --linux-source "$LINUX/tools/testing/selftests/nolibc/nolibc-test.c" \
    --build "$B/build/image" --output "$B/$suite" --replay "$@" \
    --qemu "$B/qualified/qualified-qemu/runtime/run-qemu"
done
```

Reproducing a saved trace requires the same workload ELF and host projection.
Different C compilers or linkers can change these even with the same kernel
image. Replay chooses a build-specific archive by the SHA-256 of compat.json
when one exists and checks the archive against the local rebuild. The
snapshot profile has a second such archive. A mismatch fails replay.

Under high startup load, `export HEPTA_QMP_STARTUP_SECONDS=45` can extend
the initial QMP handshake allowance for a run. Unset it to restore the
four-second default. Guest completion and decoding checks remain in place.

## Exercise mixed file operations

For the timer-enabled truncate profile, reuse the qualified tools from
the preceding build. Choose a Linux filesystem that implements
FALLOC_FL_ZERO_RANGE and copy_file_range for the temporary oracle files.
The example places them in the repository working directory. A tmpfs
may reject ZERO_RANGE.

```sh
Q=build/compat/qualified
T=$Q/qualified-tools
K=$T/kernel/compiler-rebuilt-2
P=build/timer-profiles
G=build/truncate
EMU=$Q/qualified-qemu/runtime/run-qemu
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA" --kernel-compiler "$K" --output "$P" --with-timer
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA" --kernel-compiler "$K" --output "$P" --with-timer --verify
python3 -I -S -B tools/build_disk_init_compat.py \
  --output "$G" --kernel-compiler "$K" \
  --core-compiler "$T/core/native-compiler-rebuilt-2" \
  --disjoint-compiler "$T/disjoint/compiler-rebuilt-2" \
  --resource-compiler "$P/bootcall/compiler-rebuilt-2" \
  --task-compiler "$P/userviews/compiler-rebuilt-2" \
  --timer-compiler "$P/timercall/compiler-rebuilt-2" \
  --extended --usercopy truncate
python3 -I -S -B tests/test_disk_init_compat_matrix.py \
  --build "$G" --qemu "$EMU" --output build/truncate-queries --linux-volume .
python3 -I -S -B tests/test_disk_init_compat_matrix.py \
  --build "$G" --qemu "$EMU" --output build/truncate-queries --linux-volume . --replay
python3 -I -S -B tests/test_disk_init_file_sequences.py \
  --build "$G" --qemu "$EMU" --output build/sequences --linux-volume . --seed 26 --pairs 3
```

Each seed chooses 24 operations over two files and four descriptors. It
includes truncation, allocation, seeking, sequential and positional I/O,
sendfile and copy_file_range. Both guest boards must reproduce the Linux
return values, shared offsets and final bytes, with metadata projected
into the guest's fixed statx format. An entire 4 KiB result page is checked.
The [three recorded pairs](../validation/disk-init-file-sequences-20261226/pairs.jsonl)
use Python 3.12.16. Compare disk and page hashes when reproducing them.
Timing and the number of QMP requests vary.

To test over a duration, replace `--pairs 3` with `--seconds 145800` and use
a new output path. The test starts a pair only while within the requested
window and waits for that pair to finish. Each receipt is flushed after both
wire replays. The first pair and any failing pair retain raw observations.
Later successful pairs retain the seed and hashes only. To inspect one of
those seeds again, use `--seed N --pairs 1`.

## Remaining limits

The compatibility profiles retain 100 original native objects from the
runtime102 capture. The frame and usercopy providers are replaced and
additional HIA startup providers linked. Assembly still performs entry,
transport and return operations. There is one runnable init task, one root
directory with volatile children, two bounded RAM files and no general
persistent filesystem. The interrupt-driven task-owner experiments use
a separate guest. Passing the extracted expressions does not establish
whole upstream selftest, LTP, SMP or full Linux acceptance. The open
obligations are tracked in [coverage.json](../compatibility/coverage.json).
