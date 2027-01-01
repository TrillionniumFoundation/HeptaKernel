# Reap events committed into the accounting owner

## Native qualification — 2027-01-01

The complete ordinary-buffer composition now compiles and executes as native
HIA. The final reviewed campaign, **r2**, retains all six complete objects:
the reap caller, wait4/rusage step, wait4 planner, terminal/wait owner, numeric
rusage provider and accounting owner. The original HIA and ABI remain byte
identical to their source-only publication.

| Final campaign evidence | Observed result |
| --- | ---: |
| Complete objects / typed ABI records / external relocations | 6 / 20 / 7 |
| Complete exported functions checked | 13 |
| Correct-object calls with complete three-root observations | 272 |
| Calls into separately compiled high-status providers | 8 |
| Calls with three inaccessible PROT_NONE pages | 12 |
| Total actual HIA entry calls | **292** |
| Retained root uses after initial allocation | 26 |
| Production graph required stack / fixed capacity | 49,744 / 65,536 bytes |
| Maximum required stack across the three compiled graphs | 49,888 / 65,536 bytes |
| Rejected saved-evidence alterations | 6 |

The byte oracle covers all four wait dispositions; parent identity and
canonical-owner admission; child-event binding; full-width raw requests;
modulo-64 additive counters; unsigned child RSS maxima; signed rusage time
projection; and retained consume-once histories. It checks every byte of
all three allocations and their leading and trailing canaries. Each retained
flow uses the same actual owner/work allocations without resetting them to
model outputs.

An owner revision of UINT64_MAX refuses a normal-child publication after
private wait consumption while preserving the complete external owner,
unconsumed external ledger and previous public result. Non-child dispositions
accept the same maximum revision and skip malformed accounting-owner data.
Two separately compiled provider variants return the full value 2^32;
the caller preserves that nonzero status and publishes no external commit.
All twelve protected-memory calls reject an incorrect root length before
accessing any of their inaccessible pages.

The builder verifies every parameter, effect, physical register-word count
and call marker in all twenty ABI records. It binds all original object text
into the final library, permits only the seven declared relative-call
relocations, and checks every export under the existing three-times-peak
plus 4,096-byte reserve policy. Fresh replay verifies the retained raw
observations without loading a native library, compiling HIA or making new
target calls. Static stack decoders remain explicit replay inputs.

The complete [native evidence package](../validation/native-task-accounting-reap-v1-20270101/README.md)
retains both the initial r1 campaign and the final r2 campaign, their original
source closures, objects, compiler outputs, native observations, replay
results and qualified compiler inputs. The r1 and r2 counts are separate
campaigns; the table above reports only r2. Saved controls reject status
truncation, a changed public-result byte, a changed retained allocation
address, a missing return observation, an incorrect entry count and an
incorrect object hash.

### Reproduce

Use the locked Core and disjoint compiler profiles with a fresh output directory:

~~~sh
python3 -I -S -B tests/test_task_accounting_reap_v1.py \
  --core-compiler /absolute/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/disjoint \
  --output /absolute/fresh-accounting-reap

python3 -I -S -B tests/test_task_accounting_reap_v1.py \
  --verify-only /absolute/fresh-accounting-reap/report.json

python3 -I -S -B tests/test_task_accounting_reap_saved_v1.py \
  --report /absolute/fresh-accounting-reap/report.json \
  --output /absolute/fresh-accounting-reap-saved-controls
~~~

This qualification covers the serialized resident-buffer contract below.
Default-runtime current-task acquisition, faultable usercopy and the
architectural syscall/guest connection retain their integration requirements.

## Initial source-only publication

At its initial publication, this ordinary-buffer component was SOURCE_ONLY_UNEXECUTED. Its HIA,
ABI, read-only source author and compact source lock were authored as text,
stored as GitHub blobs and read back completely. No Python author, AST,
model, test, compiler, HIA subject, native subject, host command, guest or
CI was executed. Two provider call sites exist in the new source; observed
provider calls for this delivery are zero. No original provider is changed.

native_task_accounting_reap_v1 connects the existing normal-child wait/reap
step to the existing HIAACO01 accounting owner. A successful normal-child
event updates the CHILDREN record already consumed by accounting snapshots
and times values. The caller does not supply a separately recomputed parent
cumulative total.

This is serialized ordinary state composition. Real terminal sampling,
authenticated current, locks, physical atomicity, syscall routing and user
copyout remain separate obligations.

## Complete source custody

The entry imports the complete unchanged native_task_wait4_rusage_step and
native_task_accounting_publish. The former retains its complete original
wait4 planner, terminal/wait owner and numeric rusage providers. All original
functions and exports in those objects remain required.

The source lock records ten complete original source/ABI file identities at
HeptaKernel commit 0ef1a8a602591eee7308ceb19c982ec72cc16434, plus complete
fixed Linux file identities and relevant complete-function boundaries.
Existing immutable Git blobs provide custody; no historical archive is
repacked and no aggregate planner is involved.

| New file | Complete Git blob | Bytes |
| --- | --- | ---: |
| src/task_accounting_reap_v1.hepta | 92ce3609a6b63b45005c1231e7f11dafc160abe0 | 13528 |
| compatibility/task-accounting-reap-v1-abi.json | 09e94b3626773a45b91aa23ad11ce35e9b5c8340 | 12307 |
| tools/author_task_accounting_reap_v1.py | 0e318649a5221126bbffd2312ce5de035473d898 | 15992 |
| compatibility/task-accounting-reap-v1-source-lock.json | 5e6f86b3a83771699ad879d111cc5938854150ab | 4709 |

The HIA has a 10152-byte new literal prefix and
3376 bytes of complete original wrs_read64,
wrs_write64 and wrs_copy helpers. Only those function names become acrp_read64,
acrp_write64 and acrp_copy. The literal inverse restores all original helper
bytes. This text comparison is not candidate execution.

## Exact roots

The public entry takes readbuf raw64, mutbuf live576, mutbuf work2368 and
returns a private u64 component status. The ABI uses six machine argument
words. Roots must be fully allocated ordinary live buffers, pairwise disjoint
and stable under the same exclusive serialization for every reader/writer.

Raw64 is exactly the original wait4-rusage request. Its full-width parent
identity/registry epoch and raw PID/options arguments keep their original
meanings. No new expected-identity request is added.

| Live interval | Contents |
| --- | --- |
| [0,328) | Complete original HIAACO01 accounting owner |
| [328,456) | Complete original terminal/wait ledger128 |
| [456,488) | Original child binding32: version, PID, incarnation, event epoch |
| [488,576) | Original child terminal raw88, including reaped descendants |

The only persistent parent total is owner.CHILDREN [152,240). The original
single-thread-leader owner still has SELF [64,152) exactly equal to THREAD
[240,328). Parent SELF RSS is never merged into CHILDREN.

| Work interval | Contents |
| --- | --- |
| [0,272) | Public original wait4-rusage result |
| [272,608) | Private original step live336 |
| [608,1832) | Private original step work1224 |
| [1832,2160) | Private original accounting owner328 |
| [2160,2368) | Private original publication request208 |

The private legacy live336 is built from ledger128, owner.CHILDREN88,
binding32 and child terminal88 in the exact old layout. Existing initialized
owner/ledger objects are supplied by their real owners; this module creates
no task, identity, terminal event or lifecycle authority.

## Processing and refusal order

All exact lengths are checked before payload access. The original step is
called on private sibling ranges [272,608) and [608,1832). Both loans end
before its complete u64 status is tested. A nonzero status returns without
external state or public-result stores.

Only after zero step status does the original disposition at private result
offset 24 select the path. PENDING, WNOHANG without an event and ECHILD skip
all accounting-owner header, identity, canonical-state and revision checks
and skip accounting_publish. Initial staging copies CHILDREN bytes, but the
original step does not validate unused accounting for these dispositions.
The entire external live576 stays unchanged.

For a normal-child result:

1. Compare owner PID/incarnation to the validated private ledger parent
   PID/incarnation. Matching bytes associate existing records; they do not
   authenticate a scheduler/current task.
2. Copy complete owner328 privately and construct original publish208:
   constant version1; current owner PID/incarnation/revision; unchanged
   SELF88; and the original step's merged parent children88.
3. Call the complete original accounting publisher on private request208
   and private owner328. End both loans before testing the full-u64 return.
4. After both private providers succeed, copy the complete new owner328
   and ledger128 back to live. Child binding32 and terminal88 stay intact.
5. Copy original result body264 into public [8,272), then write the original
   HIAW4R01 READY word at offset 0 last.

Rejection priority follows this source order. Raw/step failures precede
every owner check. After normal-child step success, parent mismatch returns
private -11 before the publisher's canonical-owner checks. With a matching
parent, the original publisher retains its request/canonical-state/revision/
payload refusal order. Do not replace this with an invented earlier owner
validation rule.

Every normal nonzero return preserves all live576 bytes and the previous
public272. Private scratch may change. A shape refusal preserves all work
bytes. A previously valid READY result grants no new authorization after a
nonzero current return.

At owner revision UINT64_MAX, normal-child publication refuses before any
external commit: the external ledger is still unconsumed and the owner is
unchanged. The same MAX revision does not block an admitted non-child
disposition. On successful normal-child consumption, revision advances once
even if all child additive counters are zero. SELF/THREAD stay identical to
their old complete bytes.

The original CONSUMED state and registry epoch prevent a second merge.
Replaying the old expected epoch is stale; an appropriate refreshed request
produces the original no-child result without another owner publication.

Shape errors use private full-u64 -22; parent mismatch uses private -11.
Original nonzero provider results are forwarded without narrowing.
ABI full-u64 status/READY constants are decimal strings to avoid JSON
consumer precision loss. These values are separate from the original wait
disposition and planned Linux result.

## Publication and numeric limits

Owner, ledger and result copies are sequential ordinary writes. READY-last
is a sequential output marker, not physical atomicity, a memory-ordering
protocol or a concurrent commit proof. Unexpected machine faults or broken
allocation/lifetime contracts have no rollback guarantee.

The original merge remains eight additions modulo 2^64 and unsigned RSS
maximum with equal page-shift units. Child terminal records already contain
adjusted CPU nanoseconds and per-contributor normalized 512-byte I/O blocks.
No early time truncation, second I/O conversion, saturation or parent SELF
RSS contribution is added. Returned child rusage is still the terminal
child total before merging into the parent's children total.

## Fixed complete Linux functions

The Linux basis is gregkh/linux commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The complete functions read were:

- kernel/exit.c: wait_task_zombie, lines 1185 through 1309, complete file
  blob 25a68e1a960529dbeb2dd3f966d81a21f8fe1399.
- kernel/sys.c: getrusage, lines 1849 through 1935, complete file
  blob 755bfa5ccd92c632298a84954e79e662cef0e442.

wait_task_zombie accumulates children accounting after obtaining unique reap
ownership. The existing ordinary terminal ledger supplies the bounded
logical consume-once path used here. Linux also handles task lifetime, locks,
WNOWAIT, ptrace, groups and additional accounting fields; this module does
not claim those wider paths. getrusage excludes the current parent's mm RSS
from RUSAGE_CHILDREN; the separate CHILDREN owner record preserves this rule.
Complete file identities, byte counts and function bounds are recorded in
the source lock.

## Read-only author and qualification

The author has no write mode. Default and --check read all ten original
source/ABI inputs and compare full Git blob identities and lengths. It
constructs the candidate text from the literal prefix and complete renamed
helpers, checks their exact inverse, compares the whole HIA file, and pins
the complete new ABI/source lock. It imports no provider author, evaluates
no HIA/AST/model, starts no subprocess and uses no network. Fixed Linux
references are recorded identities; this author does not claim to reread
remote Linux bytes.

The read-only author passes its complete-text check. The r2 campaign above
compiles and executes the complete caller/provider graph and measures every
export under the unchanged 65,536-byte policy, with the required capacity
3 * (bound + 8) + 4,096. The maximum observed requirement is 49,888 bytes.

Default-runtime integration requires real samples, current-task provenance,
exclusive lifetime and the faultable usercopy/syscall path. These retain their
separate entries in the whole-Linux acceptance ledger.
