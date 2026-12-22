# Owned directory copy transaction

`src/ext2_dir_owned_copyout.hepta` connects the separate probe/replay enumeration
transaction to the ordered field planner and the existing owned-page usercopy
planner and privileged terminal. Two actual locked User-view compilations have
produced identical objects. The separate
[current R4 normal device campaign](native-ext2-dir-copyout-functional.md) executes the
caller and its eleven original providers in 12 PC/Q35 boots, qualifying 194
native returns and 73,748 sector reads on 223 frozen source inputs, followed by
two zero-execution saved readers. Compilation, independent models and
guest execution retain separate original reports. Actual CPL3 capture/return,
default-runtime adoption and full Linux acceptance remain open.

The source implements the perimeter described in
`native-ext2-dir-owned-copyout-design.md`, using the frozen enumeration and field
planner as separate providers. It does not change either provider, the original
directory owner, original usercopy sources or privileged import whitelist.

## Entries and transport

Both User-view exports have the same ordered roots and return an unsigned u64:

```text
native_ext2_dir_owned_begin(raw:mutbuf160, system:mutbuf122880,
                            owner:mutbuf1336192) -> u64
native_ext2_dir_owned_copy(raw:mutbuf160, system:mutbuf122880,
                           owner:mutbuf1336192) -> u64
```

Each signature uses six scalar register words, effect mask 30 and User-view
contract 4. The caller imports exactly three functions, with one external
callsite each: ordinary `native_ext2_dir_owned_field_plan`, ordinary
`native_disk_init_usercopy_plan`, and the already allowed privileged
`native_disk_init_usercopy`. The ordinary imports have effect mask 14; the
terminal has mask 30. Their original provider metadata remains distinct from
the caller's `.hia.uabi` records.

| Action | Value | Transport responsibility |
|---|---:|---|
| COMPLETE | 0 | Raw RAX has been published; the copy phase is DONE |
| NEED_PROBE | 1 | Call the existing enumeration probe with the same retained roots |
| NEED_REPLAY | 2 | Call the existing enumeration replay with the same retained roots |
| FATAL | 3 | Stop this isolated transport and retain diagnostics and observed writes |

The normal sequence is begin, probe, copy, replay, copy. A nonpositive probe
goes directly to copy for publication. Enumeration actions are the separate
frozen enumeration ABI; transport must check them explicitly. It must not
interpret an unsigned errno or an unknown positive status as a phase action.

Local refusals return full-width `-EINVAL` for malformed shapes or bindings,
`-EBUSY` for a valid but unavailable phase or active process state, and
`-EOVERFLOW` when begin cannot increment the finite enumeration sequence.
These refusals preserve every root. A transport must stop on a local refusal;
it must not infer that earlier user writes or an enumeration commit were undone.

## Private state

The complete ABI is in `compatibility/native-ext2-dir-owned-copyout-abi.json`.
All words below are little-endian u64.

| System slice | Offset | Bytes |
|---|---:|---:|
| Existing complete ordinary owners | 0 | 65600 |
| Existing privileged transfer stage | 66016 | 4096 |
| Existing captured saved request | 79136 | 128 |
| Existing adapter request | 79264 | 16 |
| Existing process state | 79280 | 32 |
| Existing usercopy request | 79448 | 64 |
| Existing usercopy plan | 79512 | 192 |
| New field plan | 80000 | 320 |
| New copy control | 80320 | 128 |
| Complete original raw frame | 80448 | 160 |
| Existing enumeration authority backup | 81920 | 18560 |

The old path plan ends at 79960; the new regions end at 80608. The backup ends
at 100480 and intentionally overlays iovec scratch during this exclusive
directory transaction. No legacy frame operation, live iovec loan, nested entry
or concurrent mapping/owner mutation may coexist with these phases. The original
canonical state at system70112 is inactive in this isolated directory fixture.

Copy control contains `DIRCPY01`, version 1 and these relative words:

| Offset | Meaning |
|---:|---|
| 0 / 8 | Magic / version |
| 16 / 24 | Phase / expected enumeration sequence |
| 32 / 40 | Completed record bytes / completed record count |
| 48 / 56 | Current or next record index / last complete record start |
| 64 / 72 | Linux result or fatal diagnostic EIO / fatal reason |
| 80 / 88 | Current field index 0..6 / last operation status |
| 96 / 104 | Actor copy fault 0 or 1 / current record start |
| 112 / 120 | Required zero |

Phases are WAIT_PROBE=1, COPYING=2, WAIT_REPLAY=3, DONE=4 and FATAL=5.
COPYING is private to an active call; a subsequent entry observing it refuses
reentry. Begin accepts a completely zero control or a well-formed DONE control.
A completed copy control must have the previous enumeration sequence. A fresh
copy control may begin against a fresh enumeration protocol or its valid DONE
state. Sequence exhaustion is refused before raw capture or any mutation.

The frozen 416-byte enumeration protocol is not extended. The copy coordinator
writes only its two caller-owned READY words: completed bytes at relative80
and copy fault at relative88. Its other state lives entirely in the new system
slices.

## Admission and architectural publication

Begin checks root shapes, low32 syscall217, all four process words, copy-control
format/phase, enumeration format/phase, sequence relation and sequence exhaustion
in that order. It then invokes the complete original raw adapter, retained under
private names with byte-exact inverse checking. The capture operation's read-only
request is borrowed from the already zero process prefix, so a raw-adapter
refusal does not require a preceding scratch write.

The original CS/SS, RIP/RSP, flags and RCX/RIP plus R11/RFLAGS checks remain real.
Successful capture retains saved128, snapshots the entire raw160, resets all128
control bytes and copies saved128 to the owner request. Only the internal owner
syscall word becomes exact217. Full raw RAX, full FD/count words and all other
saved-register bytes are preserved. High32 syscall bits do not affect selection;
the x32 bit remains significant and does not select this route.

Subsequent copy entries compare all160 raw bytes, the complete saved-register
mapping, the normalized owner request and the enumeration's retained original
request before mutation. They check enum sequence and format. Private copies of
the frozen enumeration's read-only protocol, lookup, candidate and full authority
validators are retained under separate names with complete inverse checks.

READY admission requires all enum replay/copy diagnostics to remain zero, the
entire candidate to validate and all18560 authoritative owner bytes to equal
the saved backup. A nonpositive DONE candidate requires the actual committed
cursor/generation and the complete allowed authority transition to agree with
the saved original. Nonpositive outcomes make no user-address plan or transfer.

Only final publication writes the existing adapter request and invokes the
original adapter's result operation. It changes raw RAX at offset112 and marks
the copy control DONE. All other original raw words remain unchanged. The new
raw snapshot always retains the original incoming RAX.

## Ordered copying and record completion

For each emitted record, HIA supplies the real field planner with owner staging
at19200, snapshot slots at1072000 and the new320-byte plan. It sets the complete
request from the enum candidate byte count, record count, first live cursor,
original user base and selected record index. The field planner validates the
entire candidate and the selected numeric envelope; it does not preflight
mapping of alignment padding.

HIA consumes all six descriptors in their published order: previous `d_off`,
current inode, record length, type, trailing NUL, then name body. Inline values
are packed little-endian and staged slices are copied from the owner's private
stage into the original resident system stage. Padding and private suffix bytes
are not descriptors and are never copied to the user.

Each field runs the complete unchanged usercopy planner in direction1. A scalar
with an insufficient permitted prefix faults before any terminal call. A name
body may copy its permitted prefix and then fault. The terminal result must
equal the plan's permitted prefix. Complete-record bytes/count advance only
after all six operations complete. A failed field retains the preceding
observable user writes, current field index, last operation status and exact
stage/plan bytes. No partial record is included in the completed byte count.

The owner authority remains restored while these user writes occur. Copy ends
by publishing completed bytes and actor-fault status to the two enum words and
returning NEED_REPLAY. All candidate records completed means fault0 and the
original count is replayed. Otherwise fault1 retains a strict complete-record
prefix, including zero, under the original replay rules.

## Replay, final d_off and failures

Finalize requires WAIT_REPLAY and enum DONE. It checks complete-prefix geometry,
the enum completed/fault words, actual replay result/cursor, original request
and saved authority relation, and the exact complete18560-byte authority
transition. It also validates the completed stage record lengths and their sum,
including the retained last-record start. Cursor checks use the actual replay
cursor, snapshot cookie or first-live cursor; they never derive a filesystem
cursor by adding output record lengths.

With zero completed records, finalization publishes EFAULT without user access.
With a nonempty prefix it packs the actual committed cursor and independently
copies eight bytes to the last completed record's `d_off`. Success publishes
the complete byte count, including after a later actor fault. A final numeric
address or permitted-prefix failure publishes EFAULT and keeps the committed
cursor. The last-record start was retained before replay; no old candidate field
plan is rerun against a snapshot replaced by a shorter replay.

| Failure | Classification |
|---|---|
| Field planner EFAULT | Actor fault, replay complete prefix |
| Usercopy planner EFAULT | Actor fault, replay complete prefix |
| Insufficient scalar prefix | Actor fault, terminal skipped |
| Other field-planner error or impossible field response | Fatal reason2 |
| Other usercopy-planner error | Fatal reason3 |
| Terminal result above4096, including encoded errors | Fatal reason4 |
| Planner prefix above requested count or terminal count different from its plan | Fatal reason5 |
| Replay/complete-prefix/authority binding failure | Fatal reason6 |
| Final adapter failure | Fatal reason7 |
| Enum FATAL | Fatal reason1, enum diagnostics retained |

Fatal publication writes only copy-control phase5, diagnostic result EIO,
reason and raw operation status. It preserves raw RAX, authoritative state,
enum diagnostics and already observable writes. Malformed internal plans,
stale ownership, CR3/mode failures and terminal EBUSY are not converted to actor
EFAULT or successful bytes.

## Scope of real memory operations

The unchanged terminal validates actual CR3/PTEs/generation and then performs
masked aligned32-bit physical-alias accesses. It preserves neighboring byte
values, but these accesses can touch the surrounding owned word. This source
does not add exception tables, recoverable page-fault handlers or arbitrary
user-address stores. Exact Linux unaligned fault footprints remain unqualified.

Under stable whole-page mappings, a natural name-body failure after its NUL
succeeded is generally unreachable for the admitted255-byte names. A natural
final d_off failure is likewise generally unreachable after the earlier store
to those same bytes. Both semantic branches remain implemented; injected
refusal controls must be identified separately from reachable guest cases.
Padding-unmapped and NUL-unmapped page-edge cases are reachable under the owned
mapping contract.

## Compilation and readback

`tests/ext2_dir_owned_copyout_build_support.py` validates the original released
User-view compiler, captures the complete input closure, runs two genuine native
compilations, compares their complete object bytes and inspects every symbol,
metadata record and relocation. It does not execute privileged code on the host.
The candidate has34 functions,5 ABI records and3 external relocations. Only the
original `native_disk_init_usercopy` privileged import is present.

The first preserved setup attempt, copyout-compile-r1, failed before compilation
because its compiler directory was misspelled. The fresh r2 campaign completed
two identical actual compilations. Its report is separate from any later guest
qualification; r1 contains zero compiler invocations and r2 contains zero native
caller entries and zero guest boots.

| R2 identity | Bytes | SHA256 |
|---|---:|---|
| Complete HIA source | 114660 | `6ad11c5ca806a4aa9fc23feb6d00c7e6905171cef80d5549775ff0bcaf976342` |
| Complete native object | 100432 | `998844afb64809c8c6d61fe4fccf133bb36928ef78e0946818b860cce32ef9d7` |
| Complete object text | 97765 | `94c21b9cb49cfe68a62312b81ebfc022d0cc95bb7f28f439ba8abdcd6c8ff200` |

The build captures67 source inputs. A separate saved-report process passed the
complete reread with zero new compiler invocations, native entries or guests.

```sh
python3 -I -S -B tools/author_ext2_dir_owned_copyout.py
python3 -I -S -B tests/ext2_dir_owned_copyout_build_support.py \
  --user-views-compiler-dir /path/to/user-views-compiler \
  --output /fresh/copyout-build
python3 -I -S -B tests/ext2_dir_owned_copyout_build_support.py \
  --verify-report /fresh/copyout-build/report.json
```

Saved readback rechecks the exact source closure, released compiler prerequisites,
compiler commands and streams, original object and all structural metadata.
It performs zero new compilations, native calls or guest launches. The separate
normal guest binds every actual provider, loaded text, physical root, page-table
relationship, stack bound and retained observation. The default runtime101
route and the live 327-page workspace lifetime remain integration obligations.

## Main Make and model reproduction

The root Makefile includes the explicit candidate targets. Use a fresh output
path for each model or compiler campaign; original reports are never overwritten.

```sh
make check-ext2-dir-owned-copyout-source
make native-ext2-dir-owned-copyout-model \
  EXT2_DIR_COPYOUT_MODEL_OUTPUT=/fresh/copyout-model.json
make native-ext2-dir-owned-copyout-compile \
  EXT2_DIR_COPYOUT_USER_VIEWS_COMPILER_DIR=/path/to/user-views-compiler \
  EXT2_DIR_COPYOUT_COMPILE_OUTPUT=/fresh/copyout-build
make native-ext2-dir-owned-copyout-compile-verify \
  EXT2_DIR_COPYOUT_COMPILE_OUTPUT=/fresh/copyout-build
```

The independently authored reference imports earlier enumeration, field-plan and
usercopy models. Its original campaign passes19 fixture families,36 raw-frame
transactions,13 explicitly injected provider-control families and19 protocol
checks. It records zero compiler invocations, zero native calls and zero guest
executions. The count4097 refusal belongs to the existing bounded provider and
does not define a general Linux getdents64 limit. The directory CI workflow
captures all source/model inputs and runs source recomposition and model checks
before the older native owner, enumeration and field-plan campaigns.
