# Ordinary CPU clock and accounting transaction v1

`native_task_cpu_clock_account_v1` composes the complete, unchanged
`native_task_cpu_clock_step_v1` and `native_task_cpu_accounting_publish_v1`
providers. It stages both public owners and commits them only after both
provider calls return the full 64-bit value zero. A successful private CPU step
followed by a refused accounting publication therefore consumes neither public
revision and publishes neither owner. A retry uses both unchanged public
revisions.

This is an ordinary supplied-buffer component. Hardware sample production,
current-task authentication, scheduling hooks, interrupt hooks, syscall wiring,
guest execution, runtime adoption and full Linux acceptance remain outside its
qualification. Source generation and the integer oracle execute no native
subject calls. Actual execution is claimed only by a separately saved native
report and its retained evidence.

## ABI and ownership

The entry takes three nonoverlapping roots and returns `u64`:

| Root | Access | Exact bytes | Contents |
| --- | --- | ---: | --- |
| domain | read | 64 | Original immutable clock-domain owner |
| packet | read | 120 | Original 112-byte clock-step packet followed by expected accounting revision |
| workspace | exclusive mutable | 1880 | Both public owners and all private scratch |

The exact root lengths are checked before payload reads or writes. Shape
refusal returns 1 and preserves the entire workspace. All roots must designate
fully allocated memory, remain disjoint, and be valid for the entire ordinary
call. Declared-length tests use real valid backing allocations; they do not
establish behavior for invalid pointers, aliasing, unmapped pages or faults.

The packet retains the original sample64 and control48 without changing their
meaning. The six control words are version, TID, task incarnation, expected CPU
revision, target phase and reserved zero. The fifteenth word is the expected
accounting revision. Versions, identities, revisions and return values remain
full-width values.

| Workspace interval | Bytes | Role |
| --- | ---: | --- |
| `[0,128)` | 128 | Public CPU interval owner |
| `[128,456)` | 328 | Public accounting owner |
| `[456,904)` | 448 | Private complete clock-step workspace |
| `[904,1832)` | 928 | Private complete CPU/accounting publication workspace |
| `[1832,1880)` | 48 | Private publication request |

All boundaries are eight-byte aligned. The original providers receive exactly
their original view lengths. The complete CPU object is shared by both provider
branches; no provider function is extracted or substituted in production.

## Transaction order

1. Check all three exact root lengths.
2. Copy the public CPU owner into the private step workspace and call the whole
   clock-step provider with the original packet prefix.
3. End both borrowed views and require the entire returned `u64` to equal zero.
   Forward any other value without committing either public owner.
4. Copy the complete public accounting owner into its private publication
   workspace. Construct the publication request using version 1, the
   successfully staged CPU identity, its **resulting** revision and clock
   incarnation, and the packet's expected accounting revision.
5. Call the whole original CPU/accounting publisher. End all borrowed views and
   require the entire returned `u64` to equal zero.
6. On success, copy the staged CPU and accounting owners to their respective
   public ranges. The CPU revision and accounting revision each increment once.

Every nonzero return preserves the complete public 456-byte prefix. The private
suffix may contain conversion results, a successful CPU step, generated
requests, snapshots or successfully staged accounting data even when a later
stage refuses. The function does not promise to erase private scratch.

The final two copies are serialized bytewise publication. Exclusive caller
serialization must exclude observers until the function returns. They are not
a hardware atomic operation, a lock, or rollback after an arbitrary memory
fault. The private staging contract does not roll back effects outside these
ordinary buffers.

## Preserved provider semantics

Clock-domain and sample checks precede CPU admission. CPU admission precedes
accounting canonicality, identity and expected-revision checks. Refusal codes
are forwarded without tagging or normalization: clock and CPU positive status
namespaces can overlap, while accounting refusals use unsigned two's-complement
errno bit patterns. Every nonzero value, including a value whose low 32 bits
are zero, refuses publication.

The resulting CPU user/system totals replace only the corresponding SELF and
THREAD accounting fields. The entire CHILDREN record and every non-CPU field
are preserved. The original SELF/THREAD equality and accounting canonicality
checks still apply. A canonical input accounting owner may already contain
larger CPU counters than the supplied CPU owner; success then overwrites those
values and can decrease accounting times. This entry adds no initial
cross-owner equality admission. Accounting monotonicity requires the caller to
maintain synchronized initial owners. A dedicated canonical-mismatch case
records this behavior.

CPU and accounting revisions are independent. CPU revision `UINT64_MAX-1` can
advance to `UINT64_MAX` and its final snapshot can publish. Accounting revision
exhaustion then refuses and preserves **both** public owners. A transition to
EXITED can publish its final CPU snapshot; later CPU steps refuse under the
original state machine.

The converted time is the floor of elapsed HPET cycles multiplied by the
period and divided by one million. Nanosecond timestamp reversal is refused;
equal nanoseconds are allowed. An older raw cycle value or sample count within
the same floor interval can still succeed. Repeating the same sample with both
current revisions can succeed; repeating a stale packet refuses. No sample
sequence freshness, current identity, interrupt state or hardware authority is
authenticated here.

Raw nanoseconds at or above `2^63` remain exact unsigned bit patterns. The
existing downstream rusage projection interprets raw time as signed `s64`.
This composition does not establish nonnegative Linux timeval behavior for
those values and does not add a signed-range restriction.

## Whole-graph qualification

The complete production link contains seven objects: this transaction, the
clock-step bridge, clock domain, epoch-nanosecond converter, CPU intervals,
CPU/accounting publisher and accounting owner. It has twelve exports, nineteen
ABI records and seven external relocations. The native prelink gate admits the
complete graph using the existing 24-object capacity and original locks.

Each object is compiled twice with the qualified disjoint compiler and empty
PATH. Source bytes, compiler bytes, object text, all ABI records, all relocation
patches, canonical linker alignment padding and the complete linked text are
bound. Actual loaded complete text is captured before and after calls. The
original stack analyzer measures all twelve export graphs, including their
external provider calls, under the unchanged condition:

`3 * (complete export stack bytes + one call return) + 4096 <= 65536`.

This is an ordinary linked-graph stack check. It does not establish an actual
syscall, interrupt, guest or full-runtime stack budget.

The source snapshot also binds the complete transitive clock-domain and
converter PIN sets, including non-imported files that the original authors
read during validation. A repository-read audit hook is installed before local
imports and requires every observed repository file to appear in the snapshot.
The author, oracle, builder and observer select fresh empty bytecode-cache
directories and disable bytecode writes before local imports. Python's `-B`
flag alone would still permit existing `.pyc` reads. Existing repository
bytecode cache files are refused by the qualification gate. Qualification
outputs must be outside the source repository so artifact reads cannot become
implicit source inputs.

The independent oracle imports only prior integer/byte provider models. Its
corpus covers exact shape refusals, all original whole-step ordinary cases,
transported CPU/publication mutations, accounting canonicality and identity,
both version bounds, signed-bit time values and preservation of both owners.
One retained history actually calls the original clock, CPU and accounting
initializers. CPU and accounting initializers operate on disjoint public
subviews of the same retained 1880-byte allocation. Resource publication and
refresh also use the original accounting provider. Support calls, initializer
attempts, successful initializations and transaction calls are counted
separately. A second boundary history starts from explicitly supplied
canonical owners near maximum revisions.

Four separately identified nonproduction graphs change only a selected
complete provider's success-return constant after its stores. Step and
publication controls return either `2^32` or a nonzero full-width code whose
low bits resemble a normal provider refusal. These controls retain every
provider check, function and store and prove that private successes cannot
commit either public owner after a nonzero full-width return.

The harness journals actual addresses, subview offsets, declared lengths,
complete allocation bytes, guards and full-width statuses before mathematical
acceptance checks. Retained owner allocations cannot be replaced by the host.
The saved reader performs no target loading or new target calls. It rechecks
sources, artifacts, graph metadata, text, stack and every recorded byte;
negative saved-record checks exercise both public owners, staged results,
original initializer subviews, retained addresses and full-width statuses.

## Commands

The compiler paths must name the already qualified native compiler artifacts.
Outputs must be fresh directories; failed attempts are retained.

```sh
python3 -I -S -B tools/author_task_cpu_clock_account_v1.py --check
python3 -I -S -B tests/test_task_cpu_clock_account_v1.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /path/to/qualified/disjoint \
  --output /tmp/cpu-clock-account-native-r1
python3 -I -S -B tests/test_task_cpu_clock_account_v1.py \
  --verify-only /tmp/cpu-clock-account-native-r1/report.json
python3 -I -S -B tests/test_task_cpu_clock_account_v1.py \
  --saved-checks /tmp/cpu-clock-account-native-r1/report.json \
  --output /tmp/cpu-clock-account-saved-r1
```
