# Native uname64 component evidence — 2026-12-21

This directory records actual standalone HIA execution from a frozen 106-file
source closure based on repository head 19fd42cb7aa959f7612f0be749561b68e51fce04
plus the eleven then-uncommitted uname component files. It makes no default
runtime, guest, UTS namespace authority or complete syscall-63 acceptance claim.

## Actual result

Author recomposition, 13 pure contract/parser tests, the original qualified
disjoint compiler loader, two empty-PATH HIA subject compiles, the unchanged
native prelink24 admission gate, real native observations, and an independent
saved-replay process all passed. Durable execution job:
1a29a6b3a3e-d253-5d8b (ROG, exit 0, not cancelled, not timed out).

There were 4,730 ordinary subject calls (4,525 publications / 205 refusals)
and 26 protected-page subject calls (4 publications / 22 refusals): 4,756 total.
The full root comparison covered 21,930,344 bytes, ordinary canaries 908,160
bytes, and protected complete middle pages 319,488 bytes. Protected saved and
UTS roots were read-only and every root had inaccessible surrounding pages.
The actual source, object, linked and loaded complete text identities are in
the original reports. The complete native text is 7,380 bytes.

The independent C reference executed 14 raw Linux syscall-63 calls and one
read-only personality query. It captured the actual 390-byte six-field UTS
snapshot on host Linux 7.0.0-44-generic. This is not execution of the repository
pinned Linux source version. Its two crossing-guard EFAULT trials changed 389
and 1 accessible bytes, respectively. The full pages and raw returns are
retained. No Linux EFAULT atomicity assertion is made.

Standalone source and interface details are in docs/native-uname64.md.
The syscall coverage row remains NOT_IMPLEMENTED and acceptance remains HOLD.

## Complete payload and external tools

The archive's manifest.json binds every other regular member to its original
absolute path, byte length, SHA256 and mode. Members are named payload/ plus
the original path without its leading slash. It contains both frozen source
trees, original build/admission artifacts, complete before/after gzip traces,
all Linux-reference pages and raw snapshot, commands/stdout/stderr, initial
syntax-probe artifacts, authoritative supervisor completion, and saved replay.
There are no symlinks, hard links, duplicate names, or extra unmanifested members.

The native build's archived inputs preserve all 106 exact source files; the
original source-domain copies are also present. Reports retain original ROG
paths. Archive-only verification is complete byte verification; it is not a
claim that a relocated report has passed its original identity-sensitive
qualification loader.

The existing complete 13-compiler Library archive is referenced by exact
filename, Library id, bytes/SHA and the complete embedded external manifest.
Compiler payloads are not duplicated here. Host Python/binutils/C-compiler
binaries are external dependencies with exact identities. The compiler
qualification report is included for inspection; full original saved native
verification still requires the original domain and its bound tool files.

## Original commands and replay

The authoritative executed argv arrays are in uname64-prepare-r1/report.json.
The original component command is tests/test_x86_uname64.py --native with
--compiler, --disjoint-compiler and a fresh --output. Saved verification is:

    python3 -I -S -B /home/qian-qi/heptakernel-279157f5dc56/uname64-source-r1/tests/test_x86_uname64.py --native --verify-only --report /home/qian-qi/heptakernel-279157f5dc56/uname64-native-r1/report.json

Both the original separate-process replay and the packaging readback executed
zero new subject calls, compiler invocations or guests. The earlier syntax-only
probe executed one HIA compiler invocation and zero subject calls. Native
campaign R1 passed on its first run. One initial archive upload failed before
publication because the fresh parent directory did not yet exist; its observed
failure and create-only recovery are retained separately.
