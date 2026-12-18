# Supplied-group adjusted resource snapshot

`native_task_group_rusage_adjusted_snapshot` composes three existing numerical
providers over a caller-supplied collection of task accounting records. It
reduces the collection, adjusts the aggregate CPU pair once, and formats a
144-byte x86-64 `rusage` value. The caller's 24-byte previous CPU record is
published alongside the result only after all three providers return zero.

The module supplies no scheduler, memory, I/O, membership, identity, or locking
authority. It does not acquire a kernel snapshot, choose a `RUSAGE_*` scope,
transfer an exited thread's accounting, reap a child, route a syscall, or copy
to user memory. A caller must already own and coherently populate the records.
The new composition has source and pure-data evidence; its own compilation,
linking, stack qualification, and native execution remain separate gates.

## Entry and ordinary buffer contract

The entry uses `hepta.hia.program.disjoint.v1` with the signature
`(readbuf, readbuf, mutbuf) -> u64` and `read,write,trap` effects. On the stated
x86-64 SysV ABI, each buffer contributes an address and length, for six argument
words. All three complete roots must be live, fully allocated, ordinary,
pairwise disjoint records. Both read roots remain stable; the caller excludes
all other access to the mutable work root for the complete call.

| Argument | Exact length | Role |
| --- | ---: | --- |
| Descriptor | 64 bytes | Version, group/configuration tags, leaf count |
| Leaves | `160 * leaf_count` bytes | Contiguous canonical supplied task records |
| Work | 480 bytes | Public result and previous state, followed by private scratch |

These are record contracts. Model-only malformed-length examples do not grant
permission to call native code with an invalid pointer, a partial allocation,
overlapping roots, changed permissions, or a protected address.

All descriptor words are little-endian, complete 64-bit values. A low 32-bit
match is insufficient.

| Descriptor offset | Word | Accepted values |
| ---: | --- | --- |
| 0 | Version | Exactly 1 |
| 8 | TGID | 1 through 2,147,483,647 |
| 16 | Group incarnation | Nonzero supplied 64-bit tag |
| 24 | Page shift | 10 through 63 |
| 32 | I/O accounting enabled | Exactly 0 or 1 |
| 40 | CPU mode | Exactly 0 for tick adjustment or 1 for precise input |
| 48 | Leaf count | 0 through 115292150460684697 |
| 56 | Reserved | Exactly 0 |

The count limit is `floor((2^64 - 1) / 160)` and is checked before the group
provider multiplies it by 160. The leaves root must have exactly that product
as its length, without an extra tail. A valid descriptor may describe an empty
collection. In tick mode the later CPU provider can retain a nonzero previous
pair even when the supplied collection is empty; an empty collection alone
does not promise a zero final CPU result.

The group provider accepts the canonical 160-byte leaf format from
`task-accounting-leaf-abi.json`. Each leaf has version 1, phase LIVE or SEALED,
a bounded nonzero TID, nonzero task and group incarnation tags, a sequence,
configuration, and ten numeric counters. TGID, group incarnation, page shift,
I/O configuration, and CPU mode must agree with the descriptor. Sequence zero
requires LIVE and all ten counters zero; disabled I/O requires both byte
counters zero. Independent task sequence numbers need not match.

The complete `(TID, task_incarnation)` pair must be unique within the supplied
collection. The provider permits the same TID with different incarnation tags
and different TIDs with the same incarnation tag. These structural checks do
not establish registry authority, prove actual membership, or decide whether
the caller selected the right contributions. The provider checks duplicates
with a bounded prefix scan, using quadratic comparison time and constant
auxiliary storage.

## Public state and private scratch

| Work interval | Bytes | Contents |
| --- | ---: | --- |
| `[0,144)` | 144 | Public x86-64 `rusage` value |
| `[144,168)` | 24 | Public previous CPU record |
| `[168,192)` | 24 | Private copy of previous CPU record |
| `[192,232)` | 40 | Private aggregate current CPU record |
| `[232,320)` | 88 | Private aggregate canonical resource record |
| `[320,336)` | 16 | Private adjusted user/system nanoseconds |
| `[336,480)` | 144 | Private formatted `rusage` value |

The public contract covers the first 168 bytes. Private scratch may change on
a normal nonzero return and carries no stable result ABI. Its exact bytes can
be recorded by a future fixed-source validation campaign without becoming a
public promise for subsequent implementations.

The previous record has version 1 at relative offset 0, previous user
nanoseconds at 8, and previous system nanoseconds at 16. The caller initializes
this record and retains it for the intended group lifetime. Its three words
contain no TGID, incarnation, configuration, or membership identity. A valid
version cannot establish that the previous pair belongs to the descriptor.
Association with the same group lifetime and a compatible CPU mode remains an
external obligation. Reusing a work buffer for a different lifetime or mode
requires explicit caller management of previous state.

The old public `rusage` bytes may be arbitrary initialized bytes. Private
scratch may also start with arbitrary initialized bytes in the complete
allocation. No private tail is treated as externally authenticated state.

## Call order and normal-return publication

The composition performs these operations in order:

1. Check the descriptor length is 64 and the work length is 480. Copy public
   previous `[144,168)` to private previous `[168,192)`.
2. Call `native_task_group_accounting_snapshot` with the supplied descriptor,
   supplied leaves, and the private 128-byte view `[192,320)`. This view holds
   current40 followed by already-normalized raw88.
3. After the full 64-bit group status is zero, call
   `native_task_cputime_adjust_values` with current `[192,232)`, private previous
   `[168,192)`, and adjusted times `[320,336)`.
4. After the full 64-bit CPU status is zero, copy the 16 adjusted time bytes to
   `[248,264)`. These are exactly the user and system nanosecond words at
   relative offsets 16 and 24 in raw88.
5. Call `native_task_rusage_snapshot` with raw `[232,320)` and private rusage
   `[336,480)`. Raw88 is passed directly; no sample96 normalization is called.
6. After the full 64-bit formatter status is zero, copy private rusage144 to
   public `[0,144)`, then private previous24 to public `[144,168)`. Return zero.

Every provider result is a `u64` directly compared with `u64` zero. Any normal
nonzero result is forwarded unchanged, including any high 32 bits. All borrowed
views for that provider are ended before its status branch. The source has 14
bounded borrow views, 14 corresponding loan ends, three provider calls, and
four byte-copy calls along a successful path. Simultaneously live mutable
views are disjoint from their read inputs and other mutable views.

The two fixed outer length checks precede every write. A refusal at either of
those checks preserves the entire work root. Leaf length and leaf contents
are validated later by the group provider, after the private previous copy;
a leaf-shape refusal therefore promises preservation of public168, while
private scratch may already have changed. CPU refusal can follow a successful
group reduction. A normally returning formatter refusal can follow a private
previous update. The public 168 bytes are preserved on every such nonzero
return, and a later ordinary call may reuse the same work allocation and
unchanged public previous record.

The source does not restore private bytes on refusal. The public copies are
ordinary sequential byte copies without a publication marker or an atomic
operation. The contract requires exclusion of concurrent readers and writers;
it does not promise rollback after a trap, interruption, or hardware fault.
Complete final bytes cannot prove an otherwise unobservable intermediate
store order. Source order and eventual complete machine-code identity are
separate evidence from ordinary completed-call observations.

The initial length refusal and the pinned providers' data refusals use the
64-bit value `18446744073709551594`, the bit pattern of signed `-22`. This is a
local component status. No Linux syscall errno behavior is asserted.

## Numeric semantics

### Aggregate first, then adjust CPU once

The group reducer adds user time, system time, execution runtime, faults,
converted I/O blocks, and context-switch counts modulo `2^64`. It takes the
unsigned maximum of supplied resident high-water page counts. It neither
rounds CPU time nor adjusts each leaf independently. The composition calls the
CPU provider once on the aggregate current40 record, with one previous record
for the same group lifetime.

CPU mode 1 returns the aggregate user/system bit patterns unchanged and
preserves previous24. Their mathematical sum need not fit in a 64-bit word in
this mode. CPU mode 0 first requires the mathematical previous-user plus
previous-system sum to fit in `u64`. If that total is at least the supplied
runtime, it retains the previous pair without examining the active ratio.
Otherwise the provider handles zero system and zero user counts, or computes
the exact wide-product quotient for positive counts whose mathematical sum
fits `u64`. It then clamps system and user results to preserve monotonicity.
The updated pair sums to the supplied runtime.

These are the pinned `task-cputime-values` component's numeric domains. Wrapped
aggregation can produce inputs outside the positive tick-ratio domain, in
which case the composition returns the component refusal with public state
preserved. The source does not claim equivalence to every Linux arithmetic
path for wrapping CPU sums. It also does not equate a sum of independently
adjusted thread times with group CPU adjustment.

### Convert I/O once per task

Each leaf already holds that task's accumulated read and write byte counters.
The group reducer computes `read_bytes >> 9` and `write_bytes >> 9` for each
leaf, then adds the resulting block counts modulo `2^64`. It does not sum all
bytes before shifting. Two tasks with 256 bytes each therefore contribute
zero blocks, whereas one task that has accumulated 512 bytes contributes one
block. Disabled I/O requires canonical zero byte totals and contributes zero.

The group provider's raw88 already contains block counts. The new composition
never calls `native_task_rusage_normalize_sample`, never treats raw88 as
sample96, and never shifts the group block counts a second time. Overwriting
the two CPU words leaves all non-CPU raw fields intact.

### Preserve nanoseconds until the final rusage projection

Adjusted CPU nanoseconds remain complete 64-bit values in previous24 and raw88.
Only the final `native_task_rusage_snapshot` projects time into `timeval`.
It interprets each low-64-bit nanosecond pattern as signed `s64`, floor-divides
by one billion, and converts the nonnegative remainder into microseconds.
Thus `0 <= tv_usec < 1000000`, including negative signed input. Submicrosecond
fractions are discarded only for the public formatted value, not from the
previous nanosecond record that a later call reuses.

RSS conversion is the low 64 bits of
`maxrss_pages * (1 << (page_shift - 10))`. The page shift is explicit numeric
metadata, not a hardware configuration probe. The caller must supply correct
MM/group high-water provenance; the maximum over supplied leaves does not
independently acquire that value.

The public result follows the 18 signed 64-bit slots of native x86-64
`struct rusage`, storing each slot's exact little-endian bit pattern:

| Offsets | Fields |
| --- | --- |
| 0, 8 | `ru_utime.tv_sec`, `ru_utime.tv_usec` |
| 16, 24 | `ru_stime.tv_sec`, `ru_stime.tv_usec` |
| 32 | `ru_maxrss` |
| 40, 48, 56 | `ru_ixrss`, `ru_idrss`, `ru_isrss`, all zero |
| 64, 72 | `ru_minflt`, `ru_majflt` |
| 80 | `ru_nswap`, zero |
| 88, 96 | `ru_inblock`, `ru_oublock` |
| 104, 112, 120 | `ru_msgsnd`, `ru_msgrcv`, `ru_nsignals`, all zero |
| 128, 136 | `ru_nvcsw`, `ru_nivcsw` |

## Source provenance and qualification

The composition imports the exact group-accounting revision 2 provider,
the CPU adjustment provider from source156, and the rusage formatter from
source145. The ABI records their full source and contract identities. The
`grc_copy` helper is exactly source166's `rac_copy` helper with its symbol
renamed; the author retains the same borrow/end/accept construction helpers.
The complete 5,277-byte composition HIA is pinned by SHA-256
`09c3d01a5d6447695f878d8ee910cab2d3096a3437c2789fc9cbb70518255882`.

The source-derived linked-graph expectation is four objects, six exports,
three imports, nine complete import/export ABI records, three external rel32
relocations, and 3,008 metadata bytes. The new composition object alone is
expected to have four ABI records and 1,312 metadata bytes. These are counts
to verify against actual future products. They are not observations from
this composition's compiler, linker, ABI gate, or measured stack. No prior
single-provider or other-composition result substitutes for those gates.

The original pure-data model run recorded 122 named cases, comprising 25
successes and 97 refusals, all 24 permutations of a four-leaf collection, and
96 reuse-history calls with 20 refusals. It exercised integer models of the
three pinned providers and the composition. That model report does not execute
HIA or native code. Its shape cases are data-model cases, not native pointer
or allocation experiments. The independent contract revision preserves that
original report rather than rerunning or relabeling it.

The author supports mutually exclusive `--check` and `--write-to` arguments.
`--check` regenerates HIA text and requires byte equality with the supplied
file. `--write-to` uses exclusive creation and then reads the file back. The
data oracle's `--report` option runs the pure-data model and exclusively creates
its report. `--help` does not run that campaign. Both tools reject Python
`-O` and `-OO` before entering their dependency/model paths. Source/CLI evidence
must identify the exact command that ran; an unexecuted command is not a pass.

From a checkout containing the pinned dependencies, the source-text check is:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 tools/author_task_group_rusage_adjusted_snapshot.py --check src/task_group_rusage_adjusted_snapshot.hepta
```

This module adds no default route, compiler policy, Make include, workflow,
timer, privilege operation, or native launch. The ABI's qualification fields
remain source-candidate fields until independent evidence qualifies this
exact new graph and its caller contract.

## Fixed semantic references

The existing contracts trace the numeric rules to Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` in `gregkh/linux`, including:

- [kernel/sys.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c)
  for resource aggregation, high-water selection, and populated `rusage` fields.
- [kernel/sched/cputime.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sched/cputime.c)
  for aggregate CPU adjustment and previous-time monotonicity.
- [include/linux/task_io_accounting_ops.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/task_io_accounting_ops.h)
  for the per-task I/O block conversion boundary.
- [kernel/time/time.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/time/time.c)
  and [include/uapi/linux/time_types.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/time_types.h)
  for signed nanosecond normalization and the timeval representation.
- [include/uapi/linux/resource.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/resource.h)
  for the native resource record's field order.

These source references explain the numeric choices. They do not establish
that a supplied collection was sampled from Linux or that this module has
implemented the surrounding kernel accounting lifecycle.
