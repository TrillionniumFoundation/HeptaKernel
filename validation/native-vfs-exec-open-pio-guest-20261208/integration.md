# Combined native openat and positional I/O after actual exec

This campaign closes the bounded combined-native-openat/PIO adoption gap.
It composes the already qualified openat and execution-pin positional owners
in one actual file-backed exec guest, without changing either production HIA
source. The base checkout is `ef66da86e9f3bf717b5dfcde2bdfc0e45f7b3370`.

## Result and evidence

The first and only campaign completed all six runs. Both normal PC/Q35 runs
passed; both independently compiled controls were detected on both boards.
No failed attempt is relabeled or omitted from this campaign.

| Case | Boards | Raw calls per guest | Native openat | Native PIO | First difference |
| --- | --- | ---: | ---: | ---: | --- |
| Correct owners | PC, Q35 | 71 | 8 | 18 | None |
| Openat drops newly published O_APPEND | PC, Q35 | 64 | 8 | 14 | Open publication, phase 59 |
| PIO ignores the published O_APPEND | PC, Q35 | 64 | 8 | 14 | Positional write, phase 60 |

The two positive guests supply 142 raw captures, 140 selected returns,
16 native openat calls and 36 native positional calls. Two openat calls and
30 positional calls occur after actual exec. All six guests publish the
file-backed ELF exactly once; totals including controls are 398 raw captures,
396 selected returns, 48 native openat calls and 92 native positional calls.

Each guest has four direct openat-to-PIO transitions: phases 0→1, 30→31,
34→35 and 59→60. The complete 9024-byte state emitted after the open is equal
to the next PIO input, including the FD/OFD identities, cursor, access mode,
status flags, reference count and active execution pin. The last transition
occurs after exec and carries the newly published append flag into PIO.
There are eight such transitions in the two positive guests, 24 across all
six guests. Adjacent PIO-to-open transitions are also checked for complete
state equality.

The unchanged 3734-byte ELF is SHA-256
`d5c70c891aa31fd55ff4521000b1e280d4dedc476afe945b9d92a5cd5a112d87`,
identical to the prior positional-only guest. Actual Linux 6.18.64 executes
these same bytes with exit status 0 after 37 matching setup syscalls. The
final beta contents are `UVWXYGO!\0\0xy`, hex
`5556575859474f2100007879`. The unchanged 3840-byte file admission remains in
force.

## What is composed

The new checker applies the existing positional guest derivation, then the
existing native-openat derivation, in a copied workspace. The open branch uses
the existing immutable saved128+namespace96 packet and makes one native HIA
call. The positional branch uses the existing saved-register transport and
full observer. The ordinary guest ELF, both observers and both production
HIA owners remain byte-identical to their previous qualified versions.

The active link omits `gopen_install_f0`, `gopen_pram_f0`,
`gopen_pio_admit_f0`, `gopen_dup_f0`, `gopen_close_f0` and
`gopen_flags_f0`. The old metadata and open-truncate assembly branches are
absent. `gopen_path_f0` remains only for execve's own pathname resolution;
disassembly of the actual openat branch contains no old owner, path, exec
gate or backend-planning call.

Every native openat observation reconstructs its complete 224-byte packet
from the actual raw register frame and the canonical 96-byte namespace. It
checks immutable packet and user-page bytes, and compares all 9024 state
bytes before and after against an independent object history. Each PIO
observation checks saved128, user4096 and state9024 before/after, raw R10,
unchanged FD/OFD prefix, immutable pin and all read/write effects. The two
observation streams are joined against the same history. Full raw capture,
selected-frame construction, actual post-exec CPL3 startup, return sites,
GS/MSR observations and final state checks remain active.

The openat control changes only publication of the newly allocated OFD's
append flag. Its source is selected for all opens, but every pre-exec open
has append disabled and is independently checked against unchanged history.
The first difference is the post-exec append open at phase 59. The separate
PIO control retains the correct open owner and is selected only after actual
exec by the previously qualified observer. Its first difference is phase 60.
Both controls reach phase 63, where real pread returns two bytes `GO` instead
of three bytes `GO!`; the original user program's hard-coded comparison
causes an exact CPL3 #UD at its `exec_bad` RIP. A model mismatch alone or a
generic crash does not qualify either detection.

## Production identities

| Owner | Source SHA-256 | Native text SHA-256 |
| --- | --- | --- |
| openat | `fe18eec5c5e954fa87621171308a7ff2ee3192adcbef8d0ecf1e0b24d35ec635` | `cd84c0c74291546f868fee4380e5fb81aabcb2f685b6c4029cb74d2202aec6c2` |
| positional | `94d9f80f807632327accf3429d298f53509997b597f0929d7e7e378897d31265` | `5385b49d67c683592a9e319f2d3fdb4d495952143c6e0918e38be902d501b748` |

Static custody reopens every linked object and guest ELF, verifies the complete
native text at its actual linked offset, rereads all recorded stream hashes,
and reopens the archive to compare each member's bytes. It performs no new
native calls or guest executions. The archive contains 383 files, including
175 original input snapshots, all derived fixtures, actual objects and ELF
images, both raw streams, traces, logs, process receipts, the full report and
toolchain/runtime receipts. It does not duplicate earlier validation archives.

- `qualified-originals.tar.xz`: 551600 bytes, SHA-256
  `ffb69b56a4856599d565b68e732368b4373839b86d15df859f13f61574795c1d`.
- `report.json.gz` contains the complete unchanged qualification report.
- `MANIFEST.json`, `summary.json` and `custody.json` provide per-file hashes,
  counts, source bindings and the independent archive reread receipt.

## Reproduction

```sh
python3 -I -S -B tests/test_guest_native_vfs_exec_open_pio_syscalls.py \
  --compiler /absolute/path/to/core/native-compiler \
  --kernel-compiler-dir /absolute/path/to/kernel \
  --capture-compiler-dir /absolute/path/to/syscall \
  --qemu /absolute/path/to/qemu-launcher \
  --qemu-binary /absolute/path/to/qemu-system-x86_64 \
  --output build/exec-open-pio-guest-fresh
```

The output directory must not exist. The launcher and the actual QEMU ELF are
bound separately. The original raw-capture/file-exec compile-refusal guard is
retained and checked before the isolated derived fixture is built.

## Remaining scope

This qualification uses one exclusive canonical owner, eight descriptors,
two in-memory files and one already mapped 4096-byte user window. Sequential
read in this ELF still uses the earlier assembly-coordinated path. Packet
copying, outer transport/dispatch and observation still include assembly.
General faultable user copy, shared-state concurrency, SMP, wider filesystem
semantics and whole Linux acceptance remain open. Full acceptance is **HOLD**;
`all_target_code_hia` remains false. The separately prepared sequential-v2
error-order work is not part of this checkout or campaign.
