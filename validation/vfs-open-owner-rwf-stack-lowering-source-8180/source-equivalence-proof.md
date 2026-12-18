# Owner-RWF stack lowering: source equivalence

## Exact subject and qualification

Candidate: `src/vfs_open_owner_rwf_stack_lowered.hepta.in`,
Git `48f56365ee31f73f90fc58a657d90ffb31c0a132`, 201077 bytes,
SHA-256 `b42bb0256598198e8f6874179e183b2cbaf16d7c33eb6a6c114b2dfcbaa9cb44`.
Original: `src/vfs_open_owner_rwf.hepta`,
Git `785daa40333d30d09d7ede14659821d11bce5a0a`, 184135 bytes,
SHA-256 `916787e6f95146c47398235a1d14dcba490a684b0ac89d8a28693b6b6eba7f2d`.

The six complete context patches in source-relation.json reconstruct the
candidate and invert to the entire original. Only five original definitions
change: the public root, request_at, state_at, field and put. All other 60
original definitions remain byte identical. Five private helpers are appended.
The v8 header, first-function public entry, signature, effects, opcodes and
limits are unchanged. Candidate compiler, object, native, link, stack and guest
results are all pending. This proof and the ordinary data checks do not run HIA.

## Existing stable/disjoint borrowed-view domain

The equivalence domain is the original synchronous ABI: immutable q remains
stable; mutable r and s are each exclusive and disjoint from all other live
arguments. No runtime numerical alias check is invented.

Exact fixed references establish that premise:

- docs/native-hia-borrowed-link.md, Git
  ec6567b5e609b8a562662cc3445bffacb3fb61ac: mutable views are disjoint from all
  reads/writes; external overlap violates the existing interface premise.
- docs/native-hia-static-disjoint-views.md, Git
  2848703d2a02dd25efbdc20f676b396ce29385ce: disjoint sibling slices retain this
  external contract and do not add runtime alias detection.
- docs/native-vfs-preadv2-composition.md, Git
  6f5b63ef2ffd9d57c240b90b9df473b804845c94: exact original owner identity,
  stable request, exclusive canonical graph and original transaction regions.
- src/x86_vfs_preadv2_syscalls.hepta, Git
  487651d4ea60867d5d1453a0808e9cdd28542a6c: actual call sites borrow prepare
  request arena[4192,4240), plan[4240,8472), and separate canonical[0,8992).
  Commit uses transaction[4192,12600), flat[25096,29192), a nested [0,amount)
  flat slice, and separate canonical; original loan ends follow each call.

Illegal bare SysV alias inputs are not covered. That distinction matters:
aliasing q with r could let the original initial clear change a later q read.
The source does not silently promise equality outside the original ABI.

## Exact moved public admission

The old public root checks q/s lengths, then q phase/op, then prepare r length.
The same instructions and order in rwf_admit classify:

| Route | q bytes | phase | full u64 op | s bytes | r bytes |
| --- | ---: | ---: | --- | ---: | --- |
| Prepare (0) | 48 | 0 | 5 or 6 | 8992 | 4232 |
| Commit (1) | 8408 | 2 | 5 or 6 | 8992 | Original commit checks |
| Refuse (2) | All other combinations | | | | |

The new public root maps refusal to exactly u32 4294967291 without stores.
The phase/op are not truncated. Commit gains no new outer r-size restriction.

For admitted prepare, every old open_owner wrapper condition is implied:
q>=8, phase0, r>=96, q48, s8992, and not committing. Its commit-only verify and
publish branch cannot run. It returns the plan status, or zero after a zero
plan status. For admitted commit, the old wrapper necessarily chooses phase2,
correct q/s shapes and op>4, then pio_commit. The new root directly calls that
identical function; all receipt/payload/epoch/publication checks remain.

## Exact byte-loop inlining

request_at and state_at retain the original u64-to-usize cast then inline their
original eight-byte reader. field retains wrapped base+field, the cast, then
the identical reader. put retains the cast and original eight-byte writer.
Their original loop/read_byte-or-write_byte/done suffixes are unmodified;
the old reader/writer definitions also remain in the file.

For i=0..7 the accessed index is (offset+i) modulo 2^64. Reads accumulate
octet << (8*i), and writes emit (value >> (8*i)) & 255. Induction on i proves
identical indices, values, accumulator and store order. Counts are 0,8,...,56.
Bounds checks occur on the same byte operations, so any trap has the same
preceding access/store sequence. No shift semantics, opcode or bounds rule is
changed. This argument also covers calls from unchanged broad private bodies.

## Prepare specialization

rwf_plan_headers keeps the original clear_reply of [0,96), then complete
state_valid, then the original five request-word reads in order. With q stable
and op in {5,6}, the old dispatches for 0,8,9,10,11,12,13 are false; op<=6 is
true. One jump replaces only those unreachable dispatch blocks. The entire
reserved-check block stays: positional_request, rwf_valid, zero-count-or-I/O,
and low-32-bit FD mask. Its refusal still calls original reply_error(-22,0).

rwf_plan_existing_headers retains the FD bound, source/alive test and every
OFD read, including the unused references field. Since op>2, its I/O branch is
certain. Duplicate/close branches are unreachable; their complete original
definitions remain unchanged.

rwf_plan_io_headers keeps the original access/count/range/room/ready/error
blocks. It even retains the cursor read and range arithmetic, although
positional op makes the range disjunction true. It returns after original
store_plan, removing only its nested call to fill_work. All early refusals
still set a nonzero reply error through the original reply_error; malformed
state returns status2, bounded errno refusals status0.

## Lifting fill_work without reordering stores

Old successful order:
store_plan; fill_work; return through plan_existing; plan_position;
return through open_owner; public flags/offset binding.

New successful order:
store_plan; return from all header helpers; fill_work; plan_position;
flags/offset binding.

The original store_plan writes ten u64s at 16,24,32,40,48,56,64,72,80,88.
Object is **40**, inode is **56**. The corresponding words 32 and 48 are
FD and OFD generations and must not be used as the hand-off.

A nonzero header status returns immediately as before. Zero status with
nonzero error word8 returns zero without additional writes: old plan_position
also returned zero without writes on this path, and neither old nor new tail
binding runs. Removed repeated bounded reads are harmless in the established
stable-view domain.

After successful headers, error remains zero from clear_reply; object/inode
were just stored at 40/56; q and s have not changed. The new finish reloads
those exact values and calls the unchanged fill_work. A live object is1..8,
inode1..2; original bases are384+48*(obj-1) and768+4112*(inode-1).
The last state data byte is8991. The work writes [120,4216) within r4232;
handoff reads8,40,56 are also in range. No new potentially invalid range is
accessed on this path.

fill_work is unchanged: original words96,104,112, then4096 ascending byte
copies, then status0. The original op==4 append test and positional-generation
selection stay. Only then is unchanged plan_position called. Its later
-EINVAL/-EOVERFLOW clear/reply writes still happen AFTER work bytes have been
written; optimization does not skip the work phase on those later refusals.

On successful position and error0, the original bind body writes flags at
4216, then raw offset at4224. Only function-local names were renamed to avoid
duplicate SSA names within the larger finish function. No owner state or
scratch field is introduced. Every reply store, value and order is preserved;
prepare leaves q/s unchanged. Commit follows original pio_commit exactly.

| Case | Return/result | Writes |
| --- | --- | --- |
| Wrong outer shape/phase/op or prepare r length | u32 -EIO | None |
| Malformed canonical state | status2 / reply -EIO | Original clear/header, tail unchanged |
| Invalid offset/RWF | status0 / reply -EINVAL | Original clear/header, tail unchanged |
| FD out of range/closed/wrong access | status0 / reply -EBADF | Original clear/header, tail unchanged |
| Count >4096 | status0 / reply -EINVAL | Original clear/header, tail unchanged |
| Later current-position range failure | status0 / reply -EINVAL | Original full work, then original header refusal |
| Later exhausted current OFD epoch | status0 / reply -EOVERFLOW | Original full work, then original header refusal |
| Successful prepare | status0 | Original header/work/effective-position/tail order |
| Commit | Original pio_commit result | All original checks and publication order |

The unchanged routines retain all count, signed-offset, unsigned-epoch,
partial/full-I/O, unknown-bit and finite-inode limitations. This is not a new
general VFS, arbitrary-fault recovery, concurrent ownership or Linux-completion
claim.

## Per-helper textual witnesses

The complete source relation contains every old/new byte. Additional identities
in helper-witnesses.json delimit the following full slices:

- rwf_admit: original public start/decode/dispatch/prepare sequence, only route
  return destinations and private name/effects change.
- rwf_plan_headers: original plan start/decode/reserved/run/errors, with the
  proved dispatch omission and position phase moved.
- rwf_plan_existing_headers: original existing start/source/record/io/errors,
  with the op>2 branch specialized.
- rwf_plan_io_headers: entire original plan_io except private name and return
  after original store_plan instead of nesting fill_work.
- rwf_finish_prepare: original fill_work and plan_position calls use exactly
  the proved saved/live values; original binding tail is alpha-renamed only.
- Each reader/writer wrapper retains the whole original loop suffix exactly.

This is a structural equivalence argument over existing function definitions,
not HIA parsing/execution by a new interpreter.

## Checks actually performed

The complete source has70 functions,428 blocks and2729 operation/terminator
lines, within the unchanged128/1536/8192 and1MiB limits. All function-local
block-parameter and assignment names are unique; all textual call targets
exist. Six unique literal substitutions and their complete inverse were
checked against whole files. Sixty original functions are exactly unchanged.

The frozen ordinary-JavaScript fixture (78fee536f27aab809341c7fd7af4b0df02cf5371)
ran only explicit ordinary-data algorithms and returned
PASS_AUTHORED_DATA_CHECKS_ONLY:
-76050 admission route/read-order cases;
-169 wrapped field-address and169 write-address algebra cases;
-384 successful-header schedule cases comparing all4232 reply bytes and every
 ordered byte-store, plus unchanged48-byte q and8992-byte s;
-eight header-error schedule cases;
-seven data controls for wrong handoff offsets, skipping work before later
 refusal, writes on failed headers, swapped tail values and reversed tail order.

The test does not parse or execute HIA or native code. Its controls are authored
data-model controls, not compiled negative implementations. Finite checks
supplement the proof; they cannot establish compiler/native/actual-stack PASS.

## Conditional stack consequence

The old frame formula, own=600+16*distinct typed names and8 per internal CALL,
predicts the original body16696, exactly matching the independently reported
actual owner body. The candidate body is8408, a conditional reduction8288.
The new maximum is:
root1048 -> pio_commit1256 -> pio_headers3176 -> io_identity1848 -> field1048,
plus four return slots.

Including the new public body, prepare-header branch is8136, finish5992,
admission3368. The advisory lists all70 definitions and every textual call,
not only a subtraction from the old longest path. Public wrapper debt is
excluded and must be preserved by the real compiler/linker.

ROOT's whole saved-graph advisory shows a RAM-positional path becomes dominant
after owner lowering. It is a separate lowering task. The old failed13-root
result and unchanged65536 policy remain. Only newly compiled/relinked objects
and the original Analyzer can close actual whole-stack qualification.

## Original executable-input declaration transform

The authoring candidate keeps v8. The actual original21 provider used the existing strict.provider_source declaration transform, selecting link-views and exports(open_owner_rwf). Frozen views input 72a17b38ccc03d72c786d57ee137d68c6560f74a has 201112 bytes and SHA-256 bb3afa0f1a6c8959d771731bf2ede61d35f20b57d4566c05a2642fdc4d7d530d. Its whole function body is unchanged from the authoring candidate. The original transformed input is 456122f7e23d71709042b66f2d56afbcef202bee. original-compile-input.json records the complete original transformer, exact prefix inverses, original views58c tool identity and old two-call/60-second compile function. No compiler was launched. A future builder must mark the candidate as an explicit source override, not original_body_unchanged.
