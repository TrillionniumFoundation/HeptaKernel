# Native readv/writev in the common VFS guest

This campaign executes the native HIA vector adapter through the common Linux
VFS router after a real file-backed `execve`. The final qualification passed
on QEMU's `pc` and `q35` machines. It also executed the identical 3,829-byte
user ELF on Linux. The original bytes, frozen inputs, independently produced
expectations, native objects, linked images, and hardware observations are
retained in
[`validation/native-vfs-iovec-guest-20261209`](../validation/native-vfs-iovec-guest-20261209/README.md).

This is a bounded native qualification. Full Linux acceptance remains `HOLD`.
The user view is one stable, captured 4,096-byte page at `0x600000`, backed by
two dense RAM inodes and eight descriptor and open-file-description slots.
This campaign gives no credit for general faultable user copying, concurrent
mapping changes, or CPL0 page-fault recovery.

## Actual results

| Executed image | PC | Q35 | Raw captures per run | Common routes per run |
| --- | --- | --- | ---: | ---: |
| Production | PASS | PASS | 73 | 66 |
| Compiled wrong vector result | DETECTED | DETECTED | 46 | 40 |
| Compiled half-page vector scatter | DETECTED | DETECTED | 46 | 40 |

The two production runs contain 40 actual `readv`/`writev` calls, 146 complete
raw syscall captures, and 132 common-router calls. All six runs publish an
actual new executable image. Including controls, the campaign observes 330
raw captures, 292 common-router calls, and 72 vector calls.

The ordinary native bundle contains 18 objects, 37 view ABI records, and 21
relocations. Adding the native packet constructor and unchanged user staging
object gives a 20-object guest bundle with 40 records and 21 relocations.
Each compiled control adds a separate vector adapter and router export,
giving 22 objects, 58 records, and 39 relocations. The separately locked
24-object prelink gate admits the same sealed object bytes used by the static
link. The original 16-object profile remains unchanged.

The complete final ELF has SHA-256
`dbc8fcb6257547782bef1e763443b25465b96f3f1f7f904d3808e4686754bcd7`.
Its size remains inside the original 3,840-byte executable admission bound.
Linux executes those exact bytes, checks all 35 post-exec syscall results and
the explicit scattered-byte witnesses, and produces the exact final `beta`
contents `5556575859474f2100007879`. Linux's result and the guest's full-byte
model comparisons are separate evidence.

## Workload and ordering

The original 38-call prefix builds the executable file, exercises exec
refusals, and performs the successful exec publication. The new, named CPL3
fixture supplies 35 actual syscall sites after that publication. All syscall
numbers carry the existing nonzero high 32-bit witness, and the original
raw160/canonical128/selected160 register checks remain active.

| Global phases | Actual behavior checked |
| --- | --- |
| 38–39 | Closed descriptor and read-only mode return `EBADF` before an oversized count or unavailable vector table is considered. |
| 40–44 | Oversized count precedes pointer access; zero count ignores the pointer; unavailable table returns `EFAULT`; all lengths are imported before an earlier invalid data base is checked; import failure transfers nothing. |
| 45–47 | A two-vector `readv` scatters `WX` and `YZ`, advances the shared description to 6, and leaves another independently opened description at 3. |
| 48–52 | `dup` creates a true descriptor alias; seeking through the alias affects the original descriptor; overlapping read destinations preserve vector order and yield `UWX`. |
| 53 | A read of the executable inode overwrites the second iovec descriptor in user memory, then continues to the destination from the immutable imported descriptor snapshot. |
| 54–59 | A valid first segment followed by unavailable memory returns positive prefixes for both `readv` and `writev`; first-segment failure returns `EFAULT`; each surviving alias observes the updated shared cursor. |
| 60–64 | A separate append description writes at inode end and acquires its own cursor; zero-count append leaves it unchanged; the older shared description retains its cursor. |
| 65–67 | Positional I/O grows the file while preserving the sequential cursor; a later multivector read observes `!`, the zero-filled gap, and `xy`; the alias observes cursor 12. |
| 68–71 | EOF stops before an unavailable data segment, but vector import still runs at EOF; a high-only count is reduced to low32 zero; closing one alias preserves the other. |
| 72 | The actual exit owner checks the complete independently predicted final canonical state. |

Unavailable segments use `0x700000`. The ELF's load segments are checked to
exclude that address. `0x601000` would be unsuitable: the identical ELF maps
that page as its user stack, so Linux would not observe an unavailable segment
there.

## Complete observation and independent expectations

The new observer fixture allocates a private arena of exactly 33,264 bytes.
The native packet constructor still constructs the same 224-byte request.
The unchanged native stage-in and stage-out functions receive only the first
4,192 bytes. Only the common router receives the complete extended arena.

| Region | Bytes | Checked behavior |
| --- | ---: | --- |
| Captured user page | 4,096 | Complete input and output bytes are compared with the independent Python model. |
| Existing private reply | 96 | Vector calls preserve the old reply; scalar calls retain their established reply behavior. |
| Vector scratch | 29,072 | Complete bytes are predicted by independent Python orchestration of separately Core-compiled unchanged providers. |
| Canonical state | 9,024 | Every descriptor, description, inode, unused byte, and execution-pin byte is compared with the independent object model. |

The pure Python object graph and vector model generate all 9,024 state bytes
and all 4,096 user bytes before any QEMU output is read. The model includes the
entire executable inode, full RAM file tails, all unused FD/OFD slots, and
publication generations. Initial user bytes and the caller's subsequent writes
are specified independently of the observed page. Errors and zero transfers
must preserve the complete user page and canonical state.

A second reference produces all private scratch bytes. It uses separately
Core-compiled copies of the unchanged owner, RAM, vector, and sequential guard
providers, with Python performing the composition. This is independent of the
new native adapter's orchestration, but it deliberately reuses the old provider
algorithms. It is not presented as an independently designed implementation of
those algorithms. The pure Python state/user model supplies that separate
semantic check. Both references must agree before a guest executes.

For every routed syscall the observer immediately records four normally
returning native calls: packet construction, stage-in, routing, and stage-out.
Every record includes its actual argument spans, return value, publication
epoch, and complete guarded roots. Stage-in and stage-out record the whole
33,264-byte arena even though their admitted view remains 4,192 bytes. The
checker also verifies the adjacent 96 bytes of user stack were not changed by
the calls, every external guard, packet immutability, staging scratch
preservation, and continuity from one arena snapshot to the next.

Each run retains compressed JSONL files containing every independently
predicted request, full input/output arena, full state, and full user page.
The actual raw frames and full byte observations remain separate binary files.
Comparison is over the original bytes; hashes provide indexing and provenance.

## Compiled controls and the exact endpoint

Both controls compile a modified HIA vector adapter twice with an empty PATH,
compile a separate router export, and link them beside the unchanged production
objects. The boot fixture selects that separate router only after the actual
exec publication. Neither control changes the captured bytes or the Python
production oracle.

The wrong-result control commits and scatters the correct first successful
read, then returns 3 instead of 4. The first discrepancy is phase 45. All state,
user, and private arena bytes still match production; only the returned result
differs. The actual CPL3 caller detects the result mismatch.

The half-scatter control commits the same correct state and prepares the same
private preview, then copies only the first 2,048 user bytes. It returns the
correct count 4. The first discrepancy is again phase 45: precisely user and
arena offsets 2048, 2049, 2560, and 2561 differ. The complete state and private
scratch match production. After its ordinary register-preservation checks, the
actual CPL3 caller detects the missing `WX` bytes.

Both boards must observe the exact deliberate `exec_bad` instruction:
vector 6, error 0, CPL 3, CS `0x43`, SS `0x3b`, and RSP `0x602000`. The
wrong-result endpoint's complete general registers match the selected native
return frame. At the scatter endpoint, every other general register still
matches that frame and RAX equals the known guard left by the caller's completed
register checker. A crash elsewhere or an unexpected exception does not count
as control detection.

## Reproduction and retained inputs

Run `make test-guest-native-vfs-iovec` with the Core, kernel, capture, views,
subviews, and separately locked disjoint compiler directories, plus the pinned
QEMU wrapper and underlying binary. The Make fragment is
`tools/vfs_native_iovec_guest.mk`; the driver also accepts the explicit
`--disjoint-compiler-dir` option. Its output defaults to
`build/native-vfs-iovec-guest`.

The driver copies all relevant source trees into an isolated workspace before
deriving the fixture. The original shared observer and original workload
profiles remain unchanged. It freezes 249 source inputs, checks their original
and derived identities, validates all compiler and QEMU identities before and
after execution, and rereads the live source inputs after the worker finishes.
The archive includes exact copies of all 249 original frozen input files.

The final report is a complete successful campaign. Earlier development runs
gave no additional credit: one revealed a full-width pointer load missing from
the new caller fixture, and another stopped at an intentionally strict but
overbroad control-source replacement assertion. The final run includes the
corrected full-width input, both actually compiled controls, both machines,
the identical Linux ELF, and all final input checks.

## Integrated main Make repeat

The complete six-run PC/Q35 matrix was also repeated through the repository
Make target after integration. The [separate retained main evidence](../validation/native-vfs-iovec-main-20261209/README.md)
contains all 2323 original files and binds all 249 frozen inputs to the current
integrated bytes. Both production runs and all four normally returning controls
pass their original checks. The identical Linux ELF is rerun as part of this
campaign. This repeat is separate from the original six runs above and from
the 48 existing-guest regression runs.
