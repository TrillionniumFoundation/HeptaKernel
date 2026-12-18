# HIA adjusted resource snapshot

`native_task_rusage_adjusted_snapshot` combines CPU-time adjustment, per-task
resource normalization and native x86-64 rusage projection in one ordinary
owned-buffer call. It stages changes to previous CPU counters until all three
components succeed. A normal component refusal leaves the complete public
snapshot and previous counters unchanged.

The unchanged dependencies are `task_cputime_values.hepta` and
`task_rusage_values.hepta`. Complete identities and imported signatures are in
`compatibility/task-rusage-adjusted-snapshot-abi.json`. Their fixed Linux
reference is commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`:

- [CPU adjustment](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sched/cputime.c)
  supplies the precise and tick branch semantics.
- [Resource accounting](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c)
  supplies maintained fields and native snapshot arithmetic.
- [Time projection](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/time/time.c)
  supplies normalized signed nanosecond-to-timeval conversion.

This composition operates on supplied values. Real coherent sampling, scheduler
and task/group authority remain obligations of a separate producer.

## Interface and work layout

The export takes `(readbuf current, readbuf sample, mutbuf work)` and returns a
full u64 status. Exact root lengths are 40, 96 and 536 bytes, lowering to six
x86-64 SysV argument words. All three roots must be ordinary, live, sufficiently
allocated and pairwise disjoint. Current and sample remain unchanged; the caller
holds exclusive access to work throughout the operation.

Current has the CPU component's version, precise/tick mode, current user time,
current system time and scheduler runtime. Sample has the resource component's
version, page shift, I/O-accounting flag and counters. Sample CPU words at offsets
24 and 32 are replaced in a private copy by adjusted nanoseconds; their original
values never determine the snapshot's CPU fields. Other sample fields retain the
resource component's semantics.

| Work range | Bytes | Role |
| --- | ---: | --- |
| `[0,144)` | 144 | Public native x86-64 rusage |
| `[144,168)` | 24 | Public previous CPU record |
| `[168,192)` | 24 | Staged previous CPU record |
| `[192,208)` | 16 | Adjusted user/system nanoseconds |
| `[208,304)` | 96 | Private sample with adjusted CPU words |
| `[304,392)` | 88 | Private normalized resource values |
| `[392,536)` | 144 | Private native rusage snapshot |

The public prefix is exactly 168 bytes. The previous-record header must equal 1,
as required by CPU adjustment. Initial public rusage bytes may be arbitrary;
private work needs no initialization contract. All ranges are 8-byte aligned,
adjacent ranges do not overlap, and the last byte is within the 536-byte root.
Existing task and terminal-owner records are unchanged.

## Control flow and publication

Length checks precede all stores. First copy public previous into its private
counterpart and sample into private work. Call CPU adjustment with current and
the two private mutable ranges. End both loans before testing the full status.

On zero status, copy adjusted CPU words into the private sample, normalize the
sample into the private raw record, then project it into the private snapshot.
Each call has a separate status check. Every nonzero u64 status is returned
unchanged and prevents later component calls. Loans end before a branch or
before the parent work root is used again.

Only three zero statuses reach publication: copy private rusage into public
rusage, then private previous into public previous. Each copy has fixed bounds
and equal source/destination lengths. No later normal-refusal branch exists.

For example, CPU adjustment may advance private previous from `(80,20)` to
`(100,100)`, after which normalization rejects an invalid page value. The caller
still sees its original snapshot and public `(80,20)` pair. A later valid call
stages from those public values again, independent of the leftover private bytes.

These are normal-call postconditions under exclusive ownership. The public copies
are not a multiword atomic publication mechanism. Interruption, arbitrary memory
faults and concurrent readers are not covered by ordinary-refusal preservation.

## Numeric rules

Precise mode copies supplied CPU values without previous-value clamping and
leaves previous unchanged. Tick mode filters stale/equal runtime, handles zero
counters, computes the complete wide-product ratio and preserves both previous
counters. Its explicit nonwrapping previous/active-ratio sum domain is unchanged.
Refusal outside that domain is a component result, not a new Linux syscall errno.

I/O conversion still occurs per contribution in 512-byte blocks, before any
separate aggregation. Page shift and configuration flags require a real producer.
Nanoseconds are retained until final projection, so previous does not lose
submicrosecond history. Large unsigned bit patterns retain the same signed
normalized-time projection as the resource provider. Peak RSS and all maintained
or zero rusage fields are unchanged.

This function does not sum a thread group or select RUSAGE_SELF, RUSAGE_THREAD or
RUSAGE_CHILDREN. Group accounting requires a coherent group CPU sample and
matching resource counters; individually adjusted thread sums are not substituted.

## Reproduction and qualification

```sh
python3 -I -S -B tools/author_task_rusage_adjusted_snapshot.py --check src/task_rusage_adjusted_snapshot.hepta
python3 -I -S -B tests/task_rusage_adjusted_snapshot_oracle.py --report /owned/new/adjusted-resource-oracle.json
```

The author can write a new file with `--write-to`. Both tools explicitly reject
`-O` and `-OO` and verify complete identities of local helper/oracle dependencies
before importing them. The private copy helper is the retained ordinary wic_copy
loop renamed rac_copy; every call supplies equal-length ranges.

The data oracle composes the pinned CPU exact-integer oracle and resource oracle.
Cases cover poisoned sample CPU fields, precision, wide ratios, stale/precise
branches, refusals after private adjustment, unchanged public prefixes and later
recovery. It records deterministic private bytes for this exact source alongside
public postconditions. These checks execute Python data operations only.

HIA compiler acceptance, complete linked text and ABI checks, reachable-export
stack bounds, ordinary-buffer calls and saved-original verification are separate
gates. This source adds no real accounting producer, previous-time lock, task
identity, RUSAGE selection, syscall routing or user-memory copyout. Full Linux
acceptance remains HOLD.
