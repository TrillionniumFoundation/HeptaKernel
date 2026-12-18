# Ordinary waitid normal siginfo formatter

This candidate adds one pure owned-buffer component:
`native_task_waitid_siginfo_normal`. It formats a completed normal-step result into
the six Linux x86_64 LP64 waitid siginfo fields. It writes exactly 24 bytes of an
already allocated 128-byte output and preserves the other 104 bytes.

The component has no imports, user pointers, privilege, task lookup, ledger
mutation or default route. The existing six normal-step files and the owner and
compiler sources remain unchanged. A source candidate, author reproduction or
Python syntax check is not native qualification; any compilation, stack result,
host campaign or Linux comparison must have its own actual execution receipt.
Full Linux acceptance remains HOLD.

## Fixed Linux rule

In the pinned Linux source, waitid initializes a local info aggregate to zero.
A positive internal result supplies a normal event and changes the public return
to zero. For a non-null, accessible siginfo destination, the wrapper then writes
six fields even when its return is negative, unless it has already returned from
an earlier rusage copy failure. Thus the supported ECHILD case writes six zero
fields while keeping the independent Linux result -10. In particular, si_errno
is zero; it is not filled with ECHILD.

Primary source:
[kernel/exit.c at 7595a62d](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/exit.c),
`wait_task_zombie` and `SYSCALL_DEFINE5(waitid)`.
The retained complete file is Git blob
`25a68e1a960529dbeb2dd3f966d81a21f8fe1399`,
51,385 bytes, SHA256
`f544201997253c81d5446dec93eba74aa588efacacb05d3415ddf736d2642a68`.

The six 32-bit fields occupy offsets 0, 4, 8, 16, 20 and 24 in the supported
LP64 layout. The four-byte hole at 12 and the 100 bytes starting at 28 are outside
those stores. They must retain their existing values, including any nonzero
padding. The generic siginfo layout and SIGCHLD fields are bound to
[include/uapi/asm-generic/siginfo.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/siginfo.h),
Git blob `5a1ca43b5fc60623d9c229f91447f83460bf77b1`,
10,783 bytes, SHA256
`22b270974fa6db12d9278a58bf412411f15c2c4e90ad861e4e0e54e662356e52`.
This is an x86_64 LP64 format contract; it does not cover x32 or another
architecture's siginfo layout.

## Interface and ownership

The released ordinary disjoint profile carries this six-word entry:

```text
native_task_waitid_siginfo_normal(
    context: readbuf32,
    result: readbuf128,
    siginfo: mutbuf128
) -> u64 effects(read,write,trap)
```

All lengths are exact, full-width lengths. Both read roots and the full writable
root must already exist and remain stable throughout the call. The output is
disjoint from both input roots. The immutable inputs may overlap each other.
Bytewise access needs no alignment stronger than one byte. Exclusive output
ownership is an external condition; neither concurrent publication nor rollback
after a hardware fault is claimed.

The context is four little-endian u64 words:

| Offset | Field | Requirement |
| --- | --- | --- |
| 0 | version | Exactly 1 |
| 8 | previous component status | Exactly the full-u64 zero returned by the immediately preceding normal-step call |
| 16 | child UID | Full-u64 value from 0 through 4,294,967,295 |
| 24 | reserved | Exactly zero |

UID validation rejects high bits. It does not silently apply a low32 mask.
The canonical UID range is required even for a no-event record, although those
records write si_uid zero. For an event the formatter uses this explicit UID;
it cannot establish that it is the real child's namespace-mapped UID.

The status word is also a caller-supplied condition, not an unforgeable token.
Its purpose is to require the surrounding caller to carry the actual preceding
return, instead of authorizing retained old READY bytes after a failed step.
Authenticated invocation provenance, current-task authority and UID lookup remain
unimplemented here.

The read-only result is the exact 16-word public record specified by
[the unchanged normal-step contract](native-task-waitid-normal-step.md).
It is bound to source Git blob
`344b3160476c70b63f87a61e517b56ee55fdb322`
and ABI Git blob `89b8e785ae0cb1dcd9fcde60e42bed901a2ae3bf`.
The formatter does not call that component or either provider.

## Checks before any write

The order is fixed:

1. Check all three exact full-width root lengths.
2. Read only context status. If it is nonzero, return formatter -11 without
   reading any result word or READY marker.
3. Validate context version, reserved word and the complete UID range.
4. Validate all sixteen result words and their relationships.
5. If the consistent result is BLOCK_PENDING, return formatter -11.
6. Write the six fixed-width fields and return formatter zero.

Bad shapes, context format or result consistency return formatter -22.
Every nonzero return preserves all 128 output bytes. Both complete input roots
are always unchanged. There is no scratch area and no partial publication before
a refusal.

Formatter status is distinct from the planned Linux result. A successful
formatter return zero says that six fields were written. It applies to ECHILD
as well as normal and NOHANG results. Formatter -11 means that this component did
not publish output; it must not replace the Linux result stored in the input.

The full result checks are:

| Result fields | Required relationship |
| --- | --- |
| READY, version, byte count, reserved | HIAWID01, 1, 128, zero |
| Disposition | One of BLOCK=0, NOHANG=1, NO_CHILD=2, NORMAL_EVENT=3 |
| Return-result-present | Zero exactly for BLOCK; one otherwise |
| Planned Linux result | Full-u64 -10 exactly for NO_CHILD; zero otherwise |
| Event-present and normal-event code | One exactly for NORMAL_EVENT; zero otherwise |
| Observation-only | Full-u64 zero or one |
| Event-consumed | One exactly for a normal event with observation-only zero |
| Registry epoch after | Full-u64 nonzero |
| Event PID | Positive signed32, from 1 through 2,147,483,647 |
| Event exit byte and encoded status | Exit from 0 through 255; full encoded status equals exit times 256 |
| Event epoch | Positive, no greater than registry epoch; strictly smaller for a consuming event |
| Non-event fields | PID, exit byte, encoded status, event epoch and event-consumed are all zero |

Observation at registry epoch UINT64_MAX remains valid, including an event epoch
equal to UINT64_MAX. A consuming result must have an older event epoch, but the
formatter does not demand that the event and registry differ by exactly one.
They describe different protocol events. This preserves the owner contract's
valid older-event cases and its maximum-epoch observation semantics.

An internally consistent BLOCK has no completed Linux result. Its placeholder
zero cannot authorize siginfo publication. Malformed BLOCK records are rejected
as -22 before this final not-ready decision.

## Exact output footprint

All fields below are little-endian u32 stores.

| Field | Offset | NORMAL_EVENT | NOHANG or NO_CHILD |
| --- | ---: | --- | ---: |
| si_signo | 0 | SIGCHLD = 17 | 0 |
| si_errno | 4 | 0 | 0 |
| si_code | 8 | CLD_EXITED = 1 | 0 |
| si_pid | 16 | Validated child PID | 0 |
| si_uid | 20 | Validated context UID | 0 |
| si_status | 24 | Exit byte; not the encoded wait status | 0 |

Successful formatting changes only byte ranges [0,12) and [16,28).
Ranges [12,16) and [28,128) remain identical. No entire-buffer clearing,
eight-byte substitute stores or synthesized padding is permitted.

The HIA write helper performs four bounded byte stores per field. All reads,
range and semantic checks have completed before the first output store.
The publishing path has no later refusal branch. That property is about ordinary
component returns under the stated owned-buffer conditions; it is not a claim
of a concurrent 24-byte atomic update or a hardware-fault transaction.

## Source reproduction and graph qualification

The new [author](../tools/author_task_waitid_siginfo_normal.py) contains the
canonical source and checks its exact digest, function order, unique SSA names,
single final LF, absence of blank lines, prior-status gate and six-field footprint.
It is a source reproducer, not an HIA interpreter. Disabled Python assertions
are refused.

```sh
python3 -I -S -B tools/author_task_waitid_siginfo_normal.py \
  --check src/task_waitid_siginfo_normal.hepta
```

The source contains seven functions and one export, with no imports or external
call targets. The expected ordinary graph is one object, one ABI record, zero
external relocations and one complete exported stack graph; expected metadata
is 352 bytes. Those are source-derived expectations, not measurements of a
compiled formatter object.

A separate builder must use the unchanged released disjoint compiler and
original admission/link validators. It must retain identical empty-PATH
two-generation compilation, complete original text and metadata, exact symbols
and relocation absence. It must analyze the whole reachable exported graph and
retain the unchanged 65,536-byte gate:

```text
3 * (export_stack_bound + 8) + 4096 <= 65536
```

No native object hash, text size, stack bound or successful formatter entry is
claimed by this source document.

## Required independent observations

The independent host campaign must cover normal consumption and observation,
NOHANG and ECHILD, a valid BLOCK, malformed and full-width input words, UID zero
and UINT32_MAX, UID overflow, PID/status bounds, epoch MAX observation and
consumption relationships. It must specifically retain a prior READY record
while changing previous component status to a nonzero value, then prove that
the formatter preserved every output byte.

Every call needs complete before/after input and output allocations, distinct
guards and allocation tails. Comparison must include all 104 untouched output
bytes and arbitrary nonzero initial field/padding bytes. Same-root histories
must retain real output transitions without host resets. Source controls must
distinguish incorrect normal returns, such as ignoring the status gate,
formatting BLOCK, clearing all 128 bytes, storing an eight-byte field, placing
ECHILD in si_errno, or masking an overflowing UID.

A later comparison may read the already retained ordinary Linux normal-history
records and qualified normal-step public results. It must use actual preceding
component status and the explicit observed UID, seed the formatter output with
the exact Linux before bytes, and compare the complete returned 128-byte region
and guards. If the retained executing kernel did not preserve the same untouched
bytes, that discrepancy must be reported rather than waived. Such reuse adds
no Linux wait calls or old-caller entries, and requires its own formatter
qualification and saved replay.

## Remaining boundary

This component does not implement usercopy, access checks, nullable pointers,
rusage, fault/protected-address cases, task or UID authority, pidfd/groups,
stopped/continued/signaled events, scheduler blocking, default syscall 247,
x32 syscall 529 or a production runtime route. It neither consumes a ledger nor
rolls back an already consumed event. The unchanged normal-step component and
the future output-transport layer retain their own separate obligations.
