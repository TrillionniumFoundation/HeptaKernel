# Native same-object VFS poll-zero dispatcher qualification

## Scope

This source prepares the first ordinary native qualification of the poll-zero
handler inside the existing `native_linux_vfs_dispatch` object. It uses the
unchanged VFS build/prelink machinery and independent literal dispatcher
fixtures. At source preparation time this new driver, its 20 synthetic
contracts and its production bundle have not been executed. Later build,
campaign and audited saved-replay reports provide separate evidence.

The already completed standalone poll leaf campaign is distinct and is not
repeated here. The integration adds private functions to one existing
dispatcher object; it does not add a 105th default object. A tested
user-space 23-object bundle proves the dispatcher chain specified below,
not the entire 104-object default image, guest entry or a new boot result.
The reports keep `default_runtime_adopted = False`, zero guest executions
and full Linux acceptance at HOLD.

Only two existing production files are candidates for a later shared-source
change: the dispatcher and its builder's metadata. This driver does not
install them, move Git refs or invoke the default Make target.

## Fixed sources and actual ABI

| Role | Git blob | Bytes |
| --- | --- | ---: |
| Candidate dispatcher | `0995ecdad841107b4f1ab7f003ea6b360c37a9ac` | 46,951 |
| Original dispatcher | `f353cd7c91e2a376de177b3787416d5c3fcfa7d2` | 24,999 |
| Candidate builder | `cca3b93588a95dae78a3adcd703f7a8b3b5d15db` | 20,347 |
| Original builder | `025249d1cdd989bc003f0fa8448582ae1d417fb6` | 20,145 |
| Embedded repaired poll leaf | `9c74b5a73fc0c469ebbbf7163dc05375d34fe812` | 21,085 |

These are respectively `src/x86_linux_vfs_dispatch.hepta`,
`tools/build_hia_linux_vfs_dispatch.py` and
`src/x86_vfs_poll_zero_v1.hepta`. The original router is recovered using
the exact inverse of the fixed source additions, then its complete bytes,
SHA256 and Git identity are checked. It is actually compiled by the original
compiler. No generated machine code is patched to manufacture a control.

The original public declaration is unchanged:

`native_linux_vfs_dispatch(request: mutbuf, arena: mutbuf, state: mutbuf)
-> u64`

Its six physical arguments are request pointer/length, arena pointer/length
and state pointer/length, in that order. Parameter codes are `[7, 7, 7]`
and effect bits are `14`. The result is real `ctypes.c_uint64` and is
never masked. Bool, float, negative host integers, over-u64 values and
changed signatures cannot stand in for that result.

The normal captures are request 224 bytes, arena 4,192 / 33,264 / 33,272 /
33,288 bytes, and state 9,024 bytes. Wrong outer shapes return the original
full-width EIO before request normalization and leave every owner byte
unchanged. With valid shapes the dispatcher sign-extends the low32 syscall
number into request bytes 4..7. That observable write is explicitly included
in the literal expected owners, including ordinary route refusals.

For nr7, the same object borrows request[0:128] and state[0:8992] read-only,
and arena[0:4096] mutable, then ends all loans before returning. Other routes
retain their original three-mutable-owner public contract. The dispatcher is
not relabelled with the standalone leaf's narrower permissions.

Each fixture has three separate ordinary mutable native allocations. Complete
before/after captures include every logical byte, prefix/suffix guard, offset,
address and allocation extent. All entire allocations must be disjoint,
including canaries. Arena tails, saved request registers and the state pin tail
are observed. Ordinary mappings are not called protected or physically
read-only.

## Poll semantics and independent literal fixtures

The implemented case is a timeout whose low32 signed value is zero.
Other timeouts return ENOSYS; no blocking or elapsed-time success is
invented. The explicit one-page count/span checks precede array and graph
access. Negative signed fds are ignored with revents zero. Invalid
nonnegative fds get POLLNVAL. Canonical regular-file readiness uses mask
0x145; events and revents are actual 16-bit fields. The returned count is
the number of pollfd entries with nonzero revents, not their popcount.

The production catalog fixes complete before/after owner bytes, lengths and
full returns. It does not use the leaf model, HIA VM or a C syscall oracle to
construct expectations. The planned candidate inventory is 57 non-poll
regressions and 28 nr7 cases, followed by one separate original-router
ENOSYS control: 86 actual calls if the campaign succeeds.

The non-poll rows retain unknown-number, FIONREAD, FD-flag and close-range
behavior across four arena layouts, plus three vector-arena errors and six
outer-shape errors. The past-EOF FIONREAD literal preserves the existing
wrapped provider result; it is not replaced by a broader Linux claim.

Seven nr7 scenarios run in each arena layout: zero-count metadata, positive
exact-end entry, mixed negative/valid/invalid fds, nonzero timeout, over-cap
count, invalid span before graph examination and malformed graph. All owner
tails remain part of each comparison.

The separately compiled original router receives the same positive poll
input as a candidate fixture. Original ENOSYS versus candidate one is
observed through two real loaded libraries. This is an actual source control,
not a synthetic target return. The older leaf r1 SSA/compiler failure remains
preserved in its own evidence; this campaign consumes only the repaired bytes.

## Original build and tool contracts

The driver calls the exact original
`build_hia_linux_vfs_dispatch.build_bundle` in an isolated worktree
containing the two candidate production files. Existing core, views,
subviews and disjoint tools are required explicitly. No compiler bootstrap
or replacement is performed.

The subviews directory must contain the original seven-file 2026-12-28
qualification, including report SHA256
`b62feb8b25f051b1043987c8c046ae2cd849f2d95a8e943ae429b2f31d2af083`.
Another report is not substituted merely because compiler bytes coincide.
All tool bytes, actual modes, candidate sources and qualification reports
are checked before and after the phase. The original core lock remains
authoritative.

The unchanged builder compiles ordinary IO, ten other VFS providers,
legacy-open, and the iovec/preadv/preadv2 groups. Repeated providers are
independently compiled in the original groups, then deduplicated only after
full-byte comparison. Candidate selection is 23 objects / 53 ABI records /
36 relocations. The original control shares the same 22 provider objects
and supplies its independently compiled old router.

| Planned build operation | Count |
| --- | ---: |
| Independent subject sources | 28 |
| Subject compiler processes, two per source | 56 |
| Core gate compiler processes | 3 |
| Total compiler attempts | 59 |
| Actual native prelink calls | 3 |
| Original linker processes | 6 |
| Original nm processes | 9 |

The prelink tuples are 3 / 5 / 2 for the original IO bundle and twice
23 / 53 / 36 for candidate/control. Both production-sized bundles use the
original capacity-24 gate. Capacity-32 source/lock dependencies remain
bound because the original builder imports them; this path does not call
the 32-object gate.

The build's audited original-builder scope contains 74 subprocess calls:
59 compilers, six linkers and nine nm processes. This is not the total
process count for all later verification: stack decoding follows separately.
The same scope observes nine dlopen attempts: three gate libraries, three
linked libraries and three `CDLL(None)` system handles used by the
original mapping support. There are three native prelink calls and zero
dispatcher fixture calls during this build. Acquisition later loads two
dispatcher libraries and performs its 86 fixtures.

## Sealed objects, exact linked text and stack proofs

The unchanged helper feeds prelink and ld the same sealed object descriptors.
Original gate receipts, complete input bundle, output, workspace, ordered
objects, compiler streams and tool-process records are retained. Original
paths and sealed descriptors are checked again; no later path reopening
supplies a different object to ld.

For candidate and control, the verifier reconstructs every object's linked
text using only the declared original relative-call relocations. Public
exports and disjoint object spans must match, and every reconstructed text
byte must equal the linked library. The original multi-object ELF profile
is preserved; it is not replaced by a single-primitive ELF layout.

The trusted GNU objdump decodes each complete linked text section. The
original stack-policy analyzer proves all 23 public exports in each of the
two libraries, giving 46 export proofs and two decoder processes per full
build verification. Return sites, absence of handoffs and policy-derived
stack capacity are checked. Build performs its initial two decodes and its
final verification performs two more. The full decoder identity remains
bound separately from the path passed to the original analyzer API.

Acquisition opens fresh fully sealed memfds for the two verified libraries.
Each call binds original file bytes, seals, full loaded text, public entry,
all 23 symbols and original object identities before and after invoking the
actual six-word function pointer. System loader/mapping support is distinct
from an original-C algorithm oracle.

## Complete source and host provenance

The freeze includes original Python providers, all selected HIA sources,
both prelink profiles and preserved predecessors, compiler profile locks,
stack policy, author/ABI/patch bindings, the new adapter, literal catalog,
contract, driver and this document.

Some original provider `binding()` functions inspect older HIA helper
bodies as data. Eleven paths are explicitly included: open-owner,
existing-path, execution-pin, fd-sidecar and fd-route sources; scalar,
fcntl, lifecycle and IO predecessors; IO and PIO admission. Only the
original ordinary VFS adaptations enter the native builder. No separate
exec-image author, ownership planner, privileged capture or guest campaign
is invoked.

The original preadv/preadv2 builders also include their eleven complete
locked Linux source files. They remain passive frozen inputs. There is no
original Linux poll syscall TU, no C compiler, and no C oracle call in this
campaign. Every fixture stores `original_c = None`; the report keeps
`original_C_oracle_claimed = False`.

The baseline preparation manifest binds 117 files / 3,085,480 bytes before
the five new qualification files are added. It identifies 57 exact matches
with the prior poll0 native78 inventory, including 50 matching the restored
timeconv157 inventory. Other files are fetched from the fixed published
Git tree or are the explicit two same-object candidate modifications.
Copied inputs must match complete bytes; an old filename alone is not a
restoration proof.

A selected host records its actual Python, core compiler, ld, nm and
objdump identities. Repository mode and old-host mode are not substituted
for the measured execution-host mode. Snapshots preserve that actual mode.
Neither a new bootstrap nor a repeated old campaign is needed to restore
the already qualified source/tool bytes.

## Acquisition, failures and saved-data rejection controls

The public `--run` launches one isolated worker with a 900-second bound.
Its receipt retains exact argv, cwd, fixed environment, positive PID,
Popen attempt, separate complete stdout/stderr identities, elapsed time,
observed terminal state and bounded process-group cleanup. Initial
failure, capture failures and cleanup events are retained separately.
Cancellation is recorded during cleanup. The standalone CLI keeps
SIGINT/SIGTERM blocked after its final terminal cutoff.

A successful acquisition records 86 actual HIA calls, 172 paired
attempt/return events and 258 complete allocations. Every full owner and
literal return is checked immediately, then by the saved verifier. If final
saved verification rejects, the phase is rewritten FAIL with its real error
and traceback, not left as a misleading PASS.

These are independent complete fixtures, not a retained-state sequence.
No observed owner or return is replaced from a model. The driver stores all
before/after owner bytes and all actual six-argument observations.

Forty saved-data controls derive from the actual acquisition: 32 record
corruptions and eight event corruptions. They exercise return and signature
types, all arguments, logical bytes, full guards, normalization, allocation
movement/overlap, missing bytes, original-control identity and typed event
pairing. The complete damaged payloads and actual verifier rejection details
are retained. No damaged-record control invokes a target.

The isolated worker verifies the build before acquisition and again during
its saved acquisition check. The parent then rechecks acquisition. Those
three verifications each decode two complete libraries, for six decoder
processes within a successful public run. They are distinct from the build's
four decodes and the later replay's two decodes.

`--replay` enables the original ReplayAudit, binds exactly the two actual
linked libraries and permits exactly two original GNU decoder processes.
It rechecks sources, tools, full original build artifacts, all 86 records,
172 events, worker receipt and 40 saved controls. It allows no compiler,
linker, loader, prelink call, dispatcher fixture or guest execution. A
saved replay PASS is not described as a second acquisition.

Each public output root must be explicit and fresh. Existing output
directories are refused. All failed attempts, raw streams, snapshots and
receipts must be retained before any revised-source attempt is authorized.

## Explicit first-execution command forms

These are declarations for root's controlled first execution. None was run
while preparing these sources. Use an existing compatible interpreter with
assertions and `-I -S -B`, existing fixed qualified tools, and fresh outputs.

```sh
/usr/bin/python3 -I -S -B tests/test_x86_vfs_poll_zero_v1_dispatch_contract.py

/usr/bin/python3 -I -S -B tests/test_x86_vfs_poll_zero_v1_dispatch_native.py --plan

/usr/bin/python3 -I -S -B tests/test_x86_vfs_poll_zero_v1_dispatch_native.py \
  --build --core-compiler /absolute/qualified/core/native-compiler-rebuilt-2 \
  --views-compiler-dir /absolute/qualified/views \
  --subviews-compiler-dir /absolute/restored/subviews \
  --disjoint-compiler-dir /absolute/qualified/disjoint \
  --output /absolute/fresh/poll0-dispatch-build-r1

/usr/bin/python3 -I -S -B tests/test_x86_vfs_poll_zero_v1_dispatch_native.py \
  --run /absolute/fresh/poll0-dispatch-build-r1/report.json \
  --output /absolute/fresh/poll0-dispatch-campaign-r1

/usr/bin/python3 -I -S -B tests/test_x86_vfs_poll_zero_v1_dispatch_native.py \
  --replay /absolute/fresh/poll0-dispatch-campaign-r1/report.json \
  --output /absolute/fresh/poll0-dispatch-replay-r1
```

`--acquire BUILD_REPORT` is the internal worker mode used once by
`--run`, not another public campaign to start separately. Import and plan
do not run the old author, source VM, leaf qualification, bootstrap or boot.

## Acceptance boundary

Acceptance requires separate actual terminal PASS reports for build,
acquisition and audited replay, with unchanged input identities. A plan,
synthetic contract or source review does not replace these observations.
The real compiler/prelink/load journals and all original capture files must
remain available, including incomplete attempts.

The precise result is same-object dispatcher behavior on the independent
85 candidate fixtures and original-router control, through the preserved
23-object native chain. This does not claim full Linux poll, timed or
blocking waits, signal-mask support, concurrent FD lifecycle, hardware
readiness, a new clock source, SMP behavior or an adopted default104 image.
A later whole-image integration must bind its own complete composition and
actual execution evidence without reusing these narrower claims.
