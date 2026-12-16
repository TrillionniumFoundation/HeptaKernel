# Lifecycle metadata: independent source-model observations

This evidence applies to the frozen `task_mm_policy_lifetime.hepta` source and
its three metadata entries. The main campaign completed **2,526** bounded
source-model calls. A separate identity-boundary campaign completed **6** more.
All 2,532 calls in those two complete PASS receipts matched an independent
Python value-and-byte oracle. The main campaign includes 17 steps that reuse
the same mutable allocation across successive calls.

These are observations of HIA text interpreted over Python bytearrays. They are
not native execution, compiler qualification, a proof for every input, a real
task/MM owner, or permission to enable a runtime route. Native subject entries,
compiler and linker invocations, library loads, prelink entries, guests and
privileged operations are all zero for this work. The metadata source has not
been changed to obtain these results.

## Exact source and analysis identities

The source delivery manifest is
`2ec831dfc3798d5872e924e0669ee8bd14c5b4aa`. Its five files are bound by complete
byte length, SHA256 and Git blob identity before and after each campaign.

| Input | Git blob | Bytes |
|---|---|---:|
| Lifecycle HIA source | `3dbe4f55c5d70bc014ba256d9266e6fd17defb9b` | 45,999 |
| Lifecycle ABI | `82720d408b94dd9a54ac50dc775bc2f4310383af` | 17,596 |
| Lifecycle conditional static derivation | `add9e164b94d2764163e53ebad4476ce8dd2199b` | 22,834 |
| Lifecycle deterministic source author | `f1ee74b268d4e0252c5ae0fc27791501f2ddf5e1` | 67,864 |
| Lifecycle contract document | `dd58d674054060a586e5003ddfee9177e72c5b8a` | 11,252 |
| Unchanged bounded HIA source model | `17640f77dd5ccaeb1a67042ca2006145cf1b286d` | 44,786 |
| Unchanged independent payload value oracle | `595e7d86152a18ba4cf63792ba8a0ac47469399e` | 19,422 |
| New lifecycle campaign driver | `4c84a8ec418b81670121e5e5f0a2b4bb86a24917` | 32,112 |
| Additive identity-boundary driver | `d23d2edf2ebaf5b96e4a7aa990a15fa7ebc42ac0` | 7,379 |

The new drivers read the fixed Python analysis files once, verify all three
identities, and execute those same verified Python bytes. They do not import a
potentially different cached `.pyc`. HIA input goes only to the explicit parser
and bounded interpreter; HIA text never becomes Python code. The source model
and payload oracle retain their original bytes and earlier evidence.

The frozen lifecycle source contains 20 functions, 118 blocks, 710 value
instructions, 118 terminators, 145 internal call sites and 116 typed CFG edges.
There are no imports, recursive calls or range subviews. The two store sites
are in `mpl_copy_proposed` and the retained `tw_write` helper.

## Modeled contract

The record has 352 bytes: a 32-byte local header, an unchanged complete
128-byte task-terminal ledger, and a 192-byte MM policy payload. A proposal is
the complete ledger followed by the complete payload, occupying 320 bytes.
The local header contains `HIAMPL01`, version 1, live/tombstone state, and a
nonzero private association generation.

| Entry | Roots in order | Successful target writes | Ordinary refusal |
|---|---|---|---|
| `native_task_mm_policy_init` | read320, mutable352 | Every byte 0 through 351 exactly once; magic is written last | No target stores |
| `native_task_mm_policy_replace` | read320, read352, mutable352 | Bytes 24 through 351 exactly once; header bytes 0 through 23 remain unchanged | No target stores |
| `native_task_mm_policy_invalidate` | read352, mutable352 | State and generation bytes 16 through 31 exactly once | No target stores |

Every call checks the complete resulting target against a separately computed
expected byte string, all readonly backing allocations against their saved
bytes, and 17-byte prefix plus 23-byte suffix guards. A permitted overlapping
readonly pair is tested using one actual shared allocation. Mutable current
always has a separate allocation. Refusal checks require an empty store-count
mapping, rather than merely observing equal final bytes.

The source model applies its existing 2,000,000-step and depth-32 bounds. The
largest observed main-campaign case used 31,504 steps and depth 7. These bounds
make the source experiment finite; they do not measure native stack use.

## Main campaign: actual 2,526 calls

| Entry | Calls | Successful transitions | Refusals |
|---|---:|---:|---:|
| init | 699 | 75 | 624 |
| replace | 1,090 | 77 | 1,013 |
| invalidate | 737 | 10 | 727 |
| Total | 2,526 | 162 | 2,364 |

All private return codes were observed. Counts across all three entries were:

| Code | Meaning | Observations |
|---:|---|---:|
| 0 | Successful metadata transition | 162 |
| 1 | Exact shape refused | 21 |
| 2 | Proposal ledger invalid or not a live child | 120 |
| 3 | Init target contains nonzero bytes | 359 |
| 4 | Expected record malformed or inactive | 574 |
| 5 | Complete stale record or changed complete ledger | 993 |
| 6 | Private association generation exhausted | 4 |
| 7 | Proposed payload format refused | 278 |
| 8 | Bounded association continuity refused | 15 |

The campaign performs a one-bit perturbation at each individual byte offset
of the 352-byte target, 352-byte saved record, 128-byte proposed ledger and
192-byte proposed payload. This is offset coverage with one selected bit per
case; it is not exhaustive coverage of all possible bit patterns. The
independent oracle determines whether a particular changed value is still a
valid transition or must be refused.

Other cases cover exact root lengths and nearby lengths, canonical empty,
waitable and consumed ledger states, PID and incarnation boundaries,
tombstones, local generation zero and UINT64_MAX, identical replacement,
limit-pair changes, locking encodings, global mapping arithmetic and error
priority. Valid pairs with global mapping epoch equal to UINT64_MAX remain
representable; no accidental intermediate overflow check is introduced.

The continuity oracle independently checks the complete ELF accounting48,
fixed brk geometry, monotonic brk/global/anonymous/heap epochs, and complete
brk64 equality when the byte-state epoch stays unchanged. It accepts a
byte-only brk change when the byte epoch advances and mapping epochs stay
fixed. It refuses a same-epoch brk change even if mapping epochs advance.
Limits may decrease below the represented usage; payload format validation
does not invent a new usage-versus-limit condition.

Across these 2,526 calls the driver compared 888,096 complete target bytes,
1,213,920 readonly allocation bytes and 245,640 guard bytes. The byte totals
include repeated comparisons across distinct cases and are not storage-size
or input-space coverage claims.

### Sequences use persistent storage

One 13-step sequence initializes a single allocation, refuses repeated init,
performs identical, limits-only, byte-only and heap-epoch replacements,
refuses stale snapshots, invalidates the current record and then refuses
stale replay and tombstone reuse. A separate four-step sequence begins from
an explicitly constructed generation-MAX-minus-one metadata fixture. One
identical replacement reaches MAX; the next replacement and invalidation
both refuse; init also refuses the nonzero target.

The driver keeps one `bytearray` for each sequence. It does not replace current
with the oracle output between steps. A saved expected record is a separate
readonly snapshot. The high-generation starting fixture is a bounded test
input, not a claim to have executed billions of prior transitions.

## Explicit live-child boundary

The retained task-terminal validator requires a positive parent PID and a
distinct positive child PID. The lifecycle component therefore represents a
live-child metadata association. It cannot be used to qualify a default init
identity with parent PID 0.

The additive six-case receipt constructs parent0/child1 and parent1/child1
records without replacing either with an invented valid lineage. For each
pair, init returns 2 and replace/invalidate return 4. All six calls preserve
every target byte and execute no target store. This source experiment checks
those numeric records; it does not observe or authenticate a running task.

### Retained failed analysis attempt

The first boundary-driver attempt completed one correctly refused init case,
then its own receipt assertion compared an empty count mapping with integer
zero. That representation error raised an analysis exception. The fixed
main campaign had already checked no stores and full preservation for that
call. The one-expression correction tests mapping emptiness. It changes no
HIA source, model core, oracle or earlier report.

The failed driver and a separately written failure description are retained.
The description is not presented as a report emitted by the failed process.
There are therefore **2,532 calls in complete PASS receipts**, and **2,533
actual component source-model calls including the one completed before this
analysis exception**. Native subject calls remain zero in both attempts.

## Independent reviews and source custody

An independent source/ABI review binds all five lifecycle files and all 13
dependencies, parses the source author's Python AST without executing it,
checks all eight copied helper bodies byte for byte, and independently
reverses the ledger's base-offset transport back to the exact original
validator. It reconstructs the complete local call graph and the transitive
write-capable closure. Every public write-capable call occurs in `commit`,
dominated by the ABI's stated validation blocks, with no status refusal after
the first write.

The review also reconstructs straight-line continuity expression trees and
checks the exact equality offsets, four monotonic epoch offsets and full-u64
generation exhaustion gates. This is a source-level review conditional on
the documented operator and alias contracts. It does not prove the compiler
or machine implementation.

A separate reviewer read the exact main and boundary drivers, all 2,526 case
identity receipts, the 17 sequence steps and all six boundary cases. The
review found no remaining issue. It executed no source-model or native entry.
The case JSONL contains the complete inventory of case identities, expected
and observed statuses, output identities and counters. It is not a dump of
every original input and output byte. Deterministic input construction remains
in the pinned driver; the small boundary case file additionally retains full
input and expected-output hexadecimal bytes.

All original reports are retained as raw bytes, including full-u64 values.
They are not reserialized through JavaScript. Every delivered file is checked
by byte length, SHA256 and Git object identity, created as an unreferenced
blob, fetched again and compared in full. No Git ref is changed by these
drivers or this delivery.

| Evidence | Git blob |
|---|---|
| Main raw report | `adedb5ea27cd27bee6792fdf9397d07aa6f37021` |
| All main case identity receipts | `8685d79dfd10932b9533d66bb2b2f98be97f531e` |
| Persistent sequence receipts | `eb9e1b52e58b7b4ed981025d6de90ccc8bbaa836` |
| Final boundary raw report | `749ead1edb440aea67306f0050b0628f2710c645` |
| Boundary full input/expected bytes and receipts | `a0a8cdeda59cf4cb5060be2a816c07bdeddb90c5` |
| Failed boundary analysis driver | `8be815419daeeba5c3a85c34f04ae8a4d7412230` |
| Boundary attempt failure description | `37fcfc8c28c6fcfb4cf6936ce1f67c400b48f27f` |
| Independent lifecycle source/ABI review | `19a629734b35221bf5a505b9d5dbd3875a9549d9` |
| Reproducible read-only source review program | `4708b502b12af0ebe45ba77ec7c5e493f8f4c0b0` |
| Independent driver and case-receipt review | `1ed26984b9dbd850e58a4c2a5f97c109843aa147` |

## Reproducing the source experiments

In a checkout containing the exact frozen sources and analysis files, choose
fresh output directories:

```sh
python3 -I -B tools/check_task_mm_policy_lifetime_source.py \
  --source-root . --output /tmp/lifecycle-source-fresh
python3 -I -B tools/check_task_mm_policy_lifetime_boundary_source.py \
  --source-root . --output /tmp/lifecycle-boundary-fresh
```

The two commands interpret source only. Existing output directories are
refused, and all supplied component and analysis pins must match. The saved
source-review program records the original review workspace paths; it is an
evidence artifact rather than a portable build entry point.

## Remaining integration obligations

None of these numeric records authenticates a current task or MM, pins its
lifetime, acquires a real guard, reads process resource limits, supplies
locked-page/default-lock facts, grants capability authorization, or binds a
record to actual physical mappings. Complete record comparison and bytewise
publication require stable readonly roots and exclusive mutable ownership
throughout the operation. External reset, storage reuse, forged bytes and
concurrent writers remain outside the component's guarantee.

The source and evidence can be reviewed and retained independently. Real
producer/owner integration, compile-only admission for this new component,
native qualification, whole-caller stack composition and any future runtime
activation remain separate work. Full Linux acceptance stays **HOLD**.
