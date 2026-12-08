# Native execution-pin I/O guest qualification

The new guest campaign passes on QEMU PC and Q35. Each normal guest executes
71 actual raw CPL3 syscalls, including a successful file-backed exec and 13 calls
to the existing 9024-byte native HIA read/write entry. Across both boards this
is 142 raw captures and 26 native I/O calls (14 reads, 12 writes). Complete
9024-byte state, 4096-byte user memory, saved inputs and selected return frames
are compared with independent expectations; all 32 execution-pin bytes remain
unchanged across each native I/O call.

The original failure was a fixture canary-address disagreement after exec.
The original pre-exec workload still checks its canary at `0x601ff8`; the
published compact test ELF checks its canary at `0x601fa0`, below argument
scratch. The isolated capture fixture now checks the address owned by the
current workload. Neither comparison is skipped. A new deliberately corrupted
post-exec canary is refused on both boards before frame admission or dispatch,
with zero native I/O observations. The production raw-capture/file-exec
unsupported-combination guard is unchanged and its refusal is retained.

The 12 observed guest runs comprise two normal executions, two canary refusals,
four malformed execution-pin or active-writer state refusals, and four detected
compiled HIA controls that omit the corresponding pin or writer check. Every
run publishes an actual file-backed executable before the qualified observation.
The normal 3605-byte ELF also executes on Linux 6.18.64: all 37 setup syscalls,
the program's own full-register/data checks and final file contents match, and
the program exits zero. This is a host-Linux comparison, not a new pinned
Linux 7.3.4 reference guest campaign.

The production HIA source is unchanged at SHA-256
`e3f2846f2a8bc9c3cb0d343831a12c165134d83da211c280f6a0d028a506ccbf`;
its executing 59,091-byte native text is unchanged at
`aa7e1f6925ac477fcf978b6432ab24dc0dae05865093d7883e9266776f4f6917`.
The earlier failed guest and completed host artifacts remain intact in
`validation/native-vfs-exec-io-host-20261207/`. They are not reclassified.

`report.json.gz` contains the byte-identical complete campaign report after decompression. `originals.tar.xz` contains
the 166 frozen inputs, exact derivations, compiled original/control objects,
ELFs, original frame/state/trace/log streams, Linux receipt and execution-tool
receipts. `MANIFEST.json` records all 433 archived files. `custody.json` records
the static input/tool/artifact reread and byte-for-byte native text checks for
all linked images; it gives no additional target-execution credit.

Reproduce using the pinned ordinary, kernel and syscall-capture compilers:

```sh
python3 -I -S -B tests/test_guest_native_vfs_exec_io_syscalls.py \
  --compiler /absolute/path/to/core/native-compiler \
  --kernel-compiler-dir /absolute/path/to/kernel \
  --capture-compiler-dir /absolute/path/to/syscall \
  --qemu /absolute/path/to/qemu-system-x86_64 \
  --output build/new-exec-io-guest-run
```

When QEMU is launched through a script, also provide `--qemu-binary` with the
actual emulator ELF path. The retained runtime is Debian QEMU 10.0.13 under TCG.

This is a bounded, exclusive-owner, one-page guest composition. General
faultable copying, SMP publication, positional I/O and combined native openat
coordination are outside this increment. Assembly still performs outer
coordination and independent observations. Full Linux acceptance remains
`HOLD`; no whole-system gate or complete syscall-table obligation is promoted.
