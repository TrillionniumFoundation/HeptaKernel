# Native VFS scalar syscall evidence — 2026-12-07

**PASS for the bounded lseek/F_GETFD integration. Full Linux acceptance remains
HOLD.** The actual main Makefile ran both the host and PC/Q35 guest targets
successfully. This increment moves saved-register decoding, owner invocation
and full 64-bit result selection into native HIA for those two paths. Other
VFS syscall coordination still remains in the assembly bridge.

## Qualified result

| Evidence | Final observation |
| --- | --- |
| Host cases | 856, comparing complete input/reply/state and canaries |
| Protected-memory calls | 18 start/end boundaries, 8 read-only or inaccessible-state cases, 3 inaccessible shape preflights |
| Host semantic controls | 9 separately compiled native controls, all detected without relying on compiler refusal or a crash |
| Positive guest execution | Six existing workloads on both PC and Q35, 12 runs |
| New native owner calls in positive guests | 188: 150 lseek and 38 F_GETFD |
| Native raw capture/return in positive guests | 918 pairs |
| Guest semantic controls | Seven native controls on both boards, 14 detected runs |
| Calls in guest controls | 244 additional raw capture/return pairs and 48 additional scalar-owner calls |
| Total actual guest runs | 26 |
| Preserved old source configurations | 12 normalized preprocessing comparisons, with the new macro disabled |
| Runtime inputs reread | 16 host inputs and 113 guest inputs |

F_GETFD succeeds while its first 384 state bytes are read-only and the
remaining **8608 bytes are inaccessible**. Its invalid-FD and unsupported-command
paths also run with the entire state inaccessible. The complete new module has
25 functions, 106 blocks and 31,742 native text bytes. Its exact source adapter
binding is retained in the reports.

The positive image links deliberately omit the previous standalone
`gopen_flags_f0` export. Both paths use one assembly ABI transport site. Each
executing HIA object's complete text is bound to the linked ELF64 and the
actual Multiboot image. Binary observer records independently check every
new owner result and every returned raw frame. The final-byte state-write
control completes all 77 calls of the base workload before the independent
full-state supervisor observer detects the corruption.

The existing Linux comparisons were repeated with their previous exclusions
intact. In particular, the O_TRUNC comparison records 86 matches and three
host error-order differences. Those differences are not counted as matches.

## Files and identities

- `summary.json` contains the precise scope, source identities, counts, Make
  command, toolchain identities and archive identity.
- `host-report.json.gz` and `guest-report.json.gz` are lossless compressed
  copies of the final executed reports.
- `compiler-probes.json.gz` records the ordinary compiler's actual closed-call
  acceptance and foreign-call, aliasing and unknown-subview refusals. These
  capability refusals are separate from semantic control detection.
- `artifact-manifest.json.gz` identifies the 892 ordinary archive entries.
  `originals.tar.xz` contains those entries plus the manifest itself: **893
  files**, all fully read back and checked after packaging.

| Artifact | SHA256 |
| --- | --- |
| HIA source | `d654486edcc474ad000e7c2f051cebae82c1285d28364393985d3162ede0dc64` |
| Final host report | `cc80e0fe206513c4defcc8e9c3e90a7e8b61d71db2c209bbe9d0a6dee11ce0a2` |
| Final guest report | `d6bbb1a793ea3bfd8aff728fdfeb57d0adb30d40ad06638ba5ed951a4d2c5305` |
| Native scalar text | `cabc6300b6244b5e25e30bdbad4eb276e283f91e1b3a51b388676af2bcc3fc6e` |
| Original archive | `b2783c1662e592936ab3baccb492cc38b7e590d67f156abd7fafc50a6c360ba5` |

The archive is **828,316 bytes** and retains 49,550,628 uncompressed file
bytes. It includes final native objects and shared objects, executed images,
all 26 raw frame/log/CPU-trace/process records, runtime source snapshots,
generated fixture bytes, the original owner subjects, changed control sources,
Make output and process status. The exact Core executable and all seven
required artifacts plus the qualification report for each of the kernel and
raw-capture compiler profiles are included. Their existing qualification was
revalidated during the final run; this increment does not count that as a new
bootstrap. QEMU and system build-tool identities are recorded separately.

The Makefile, scalar CI workflow, Make include and design document under
`integration-after-execution/` are explicitly **integration snapshots recorded
after local execution**. No remote CI execution is claimed. During root review,
the document's refusal wording was clarified: wrong lengths read no payload;
an unsupported number with correct lengths reads only the saved syscall-number
word. The final integration snapshot includes that documentation correction;
the runtime sources and reports were unchanged.

## Retained development correction

`development/oracle-correction/` preserves an initial host draft whose wrapper
and oracle both returned `-22` for an unsupported fcntl command. Review of the
existing assembly found the actual finite-profile contract was `-95`. Both
were corrected before the guest campaign and final Make qualification. The
draft report's internal PASS is explicitly withdrawn by its disposition and
receives **no qualification credit**. Original native objects and shared
objects are retained; the two changed source files were reconstructed exactly
and checked against the hashes captured in that draft report.

The development runs and final Make runs repeat the same scope. Their counts
are not added together. Only the final reports above define the qualified
counts. Reproduction and remaining integration boundaries are documented in
[`docs/native-vfs-scalar-syscalls.md`](../../docs/native-vfs-scalar-syscalls.md).
