# Owned-page positional I/O in the default runtime

The composed disk-init frame now routes `pread64` and `pwrite64` through the
same owned-page planner and physical-copy terminal as sequential I/O. This
extends the existing single-process, resident-memory profile. It does not
provide arbitrary faultable usercopy, concurrent file access, additional
processes, or complete Linux acceptance.

## Request and publication contract

Low-32-bit syscall numbers 17 and 18 outside the retained legacy buffer
interval `[0x600000,0x601000)` select the new route. Legacy addresses still
delegate to the original VM/frame owner. The raw160 frame is captured through
the retained adapter; all 128 original saved-register bytes remain unchanged.
The private request has those same bytes followed by the copied-prefix count.

`vfs_pio_preflight` remains byte-identical to its previously qualified source.
It admits the original numerical user range, original full count and original
signed 64-bit R10 offset before any pointer planning. Negative offsets precede
descriptor errors; positive offset-plus-count overflow follows descriptor and
numerical-range validation. Counts remain bounded by 4096. Permission, graph,
execution-pin, capacity and inode-generation checks retain their original
order. Neither the shared file cursor nor its generation supplies the
positional offset or needs publication headroom.

For reads, `vfs_pread_stage` obtains that admission and copies exactly the
available file prefix beginning at R10 into the staging buffer. Its original
request and complete canonical state remain unchanged; bytes after the
admitted stage prefix retain their previous values. It rejects non-read
syscalls before using the common positional admission provider. O_APPEND does
not affect reads. EOF and zero count return before planning or copying.

For writes, admission leaves staging unchanged. The existing owned-page
planner then admits an initial-process or anonymous-memory prefix, potentially
spanning two independently owned physical frames. The existing terminal
rechecks the plan and mapping ownership before copying that prefix into stage.
The terminal must return exactly the planned prefix, which cannot exceed the
admitted count. Planner or transfer failure skips file publication.

After either successful transfer, `vfs_pio_commit` revalidates the original
request and checks the copied count against the original admission. A positive
prefix temporarily normalizes only the private syscall number, RSI and RDX
for the unchanged `vfs_exec_pio_syscalls` owner. The syscall number is reduced
to its low 32 bits, RSI selects the resident stage and RDX supplies the copied
prefix. R10 is never normalized or narrowed. All three temporarily changed
words are restored before return, and the owner's signed 32-bit result is
explicitly extended to the full 64-bit syscall result.

Positional reads preserve the entire descriptor, OFD, inode and pin state.
Positional writes modify only the selected inode's bytes, size and generation.
O_APPEND selects the current file size after the original explicit-offset
checks; all shared cursors and OFD generations remain unchanged.

A zero copied prefix after positive admission returns `-EFAULT`. Reads
preserve state. A sparse write can zero and publish the hole preceding its
explicit offset, matching the retained sequential publication rule and the
separate Linux observation. An address rejected by the owned-page planner
does not reach this publication path. These are distinct bounded cases;
general fault-recovery behavior remains outside this implementation.

## Composition and evidence

The author `tools/author_disk_init_pio.py` records the exact source changes
from the retained read-stage and write-commit owners. The common admission
and full positional owner are preserved. The ordinary provider closure
contains 13 objects, 22 ABI records and nine relocations and passes the
unchanged gate24. Three providers are shared with the existing runtime only
after complete compiled-object equality. The resulting composition has 76
native objects: the retained 64 plus ten ordinary providers, one composed
owned-page frame caller and the unchanged physical-copy terminal.

The caller binds eleven external imports and thirteen call sites under the
existing `.hia.uabi` contract four. Ordinary provider metadata and the two
separately bound privileged imports retain their prior boundary. No combined
ordinary/privileged native prelink gate is claimed.

The native caller campaign passes 297 invocations and 555 instrumented
imports, comparing 25,594,272 complete root bytes and 114,048 canary bytes.
Those imports are nonprivileged doubles: this campaign establishes dispatch,
argument preservation and call ordering without executing real VFS or physical
copy providers. It retains the preceding sequential and fstat controls and
adds full-width positional offsets, low-32-bit syscall routing and exact
positional import selection.

The ordinary-provider campaign executes the actual admitted providers in
9,762 native calls, comparing 129,334,438 complete root bytes and 3,748,608
canary bytes. Its independent byte-graph oracle checks malformed roots and
graphs, descriptor permissions, pins, original offset/count error precedence,
EOF, append, sparse zero-prefix publication, partial prefixes and exhausted
OFD generations. It checks all request bytes and all descriptor/OFD/pin bytes
after every call and verifies complete loaded text before and after the run.

`tests/observe_owned_pio_linux.py` separately records 23 raw positional calls
on its observed Linux 6.18.64 x86-64 host. That ordinary-host reference checks
partial copies, sparse writes with a first-byte fault, append, signed-offset
errors and unchanged shared cursors. It does not execute HIA and is not a
boot of the pinned Linux source.

Guest execution evidence belongs to the separate
`tests/test_disk_init_owned_pio_runtime.py` campaign. Source authoring, native
compilation, host controls and Linux reference observations are not substitutes
for that campaign.

The later 77-object owned-metadata image at `d6badbd4` now passes this campaign
in [remote CI run 49044008046](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49044008046):
four guest boots execute 150 syscalls and copy 26,408 bytes. The retained
[receipt and complete job log](../validation/owned-memory-ci-d6badbd4/README.md)
bind that run to ELF32 SHA-256
`0ea0e18e3b963e1cfb1b06210197686560097331dbe3eb9e0f089fccc95de298`
and the original 256 KiB boot stack. This is actual execution of the later
77-object composition; it does not retroactively qualify the earlier
76-object native checkpoint or a subsequent changed image. Its original build
report remains `BUILT` with `runtime_qualified: false`. Full Linux acceptance
remains **HOLD**.

## Reproduce the focused controls

After producing the current native provider and frame reports:

```sh
python3 -B tools/author_disk_init_pio.py --check
python3 -B tools/author_disk_init_usercopy_frame.py --check
python3 -B tests/test_disk_init_pio_providers.py \
  --provider-report build/owned-pio-providers/report.json \
  --output build/owned-pio-provider-controls
python3 -B tests/test_disk_init_usercopy_frame.py \
  --native-report build/owned-pio-frame/report.json \
  --output build/owned-pio-caller-controls
```

Output directories must be new so that failed and passing attempts retain
their separate evidence. The default runtime build reproduces the provider
and frame reports using the existing locked compiler profiles.
