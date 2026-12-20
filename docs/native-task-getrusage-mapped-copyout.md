# HIA getrusage copyout to one admitted mapped page

`native_task_getrusage_mapped_copyout(request, work, page)` connects the existing
HIA resource-usage selector and formatter to a complete 144-byte mapped-page
write. The caller supplies one admitted, writable 4 KiB user-page mapping and
coherent accounting values. The new coordinator copies the whole native x86-64
LP64 `struct rusage`, including its zero-valued fields, after the unchanged
provider returns a full-width zero status.

The implementation adds one ordinary HIA object. The original selector and
resource-value objects, exports and byte contracts remain unchanged. Its
native graph contains three complete objects; source-derived expectations are
seven ABI records, five exports, two external relocations and 2,336 metadata
bytes. Compilation, complete-object binding and measured stack results belong
to their separately recorded build, not to these source expectations.

## Calling convention

The released `hepta.hia.program.disjoint.v1` profile carries three roots in
six machine argument words. All root lengths are checked at their full width
before any payload access.

| Root | Exact size | Role |
| --- | ---: | --- |
| `request:readbuf` | 296 bytes | Versioned mapping request and the three original accounting records |
| `work:mutbuf` | 288 bytes | Original selector workspace; private scratch throughout this interface |
| `page:mutbuf` | 4,096 bytes | Supplied writable page corresponding to the admitted virtual base |

Request words are little-endian u64 values:

| Offset | Field | Meaning |
| --- | --- | --- |
| 0 | version | Exactly 1 |
| 8 | which | Raw syscall selector; the unchanged provider interprets its low 32 bits |
| 16 | destination | User virtual address of the 144-byte result |
| 24 | admitted page base | Numeric virtual base authenticated by the caller for the supplied page root |
| 32 | SELF record | Original raw88 coherent process-group accounting |
| 120 | CHILDREN record | Original raw88 accounting of already reaped children |
| 208 | THREAD record | Original raw88 calling-thread accounting |

The supplied base must be nonzero, aligned to 4,096 bytes and at most
`2^47 - 4096`. This is the finite mapping-descriptor contract of this
component. It does not assert that Linux universally forbids mappings at
address zero or uses this address-space limit on every architecture.
Destination offsets 0 through 3,952 are accepted, including unaligned byte
offsets and the exact final 144 bytes of the page. The coordinator first checks
`destination >= base`, then computes the difference and checks it against
3,952. No user-address addition or wrapped end calculation authorizes a copy.

## Provider and publication order

After shape and version checks, the coordinator borrows request bytes
`[32,296)` and calls the unchanged
`native_task_getrusage_values_step(which, values, work)` exactly once. SELF,
CHILDREN and THREAD selection, low-32-bit scalar conversion, signed time
normalization, RSS conversion, preserved counter bits and zero rusage fields
all remain with that provider graph. Unselected raw records remain unread.

The coordinator ends the values loan and requires the actual returned u64 to
equal zero. Every nonzero provider result is forwarded unchanged. Only then
does it validate the supplied mapping descriptor and the complete destination
range. A successful range check borrows work bytes `[0,144)` and copies exactly
144 bytes into the page at `destination - base`. No refusal branch follows
the first page write. The surrounding page bytes are unchanged.

| Normal return | Cause | Observable memory |
| --- | --- | --- |
| 0 | Provider succeeded and all 144 bytes fit the admitted page | Entire rusage copied; surrounding page preserved |
| -22 as u64 | Bad root shape or version | Request, work and page unchanged; provider not called |
| Nonzero provider status | Original selector or value provider refused | Request and page unchanged; private work follows the original provider contract |
| -22 as u64 | Invalid supplied mapping descriptor after provider success | Request and page unchanged; private work contains the newly produced snapshot |
| -14 as u64 | Destination does not fit the admitted page | Request and page unchanged; private work contains the newly produced snapshot |

The whole work root is private scratch at this interface. Its first 144 bytes
are not an alternate public-success channel: a subsequent destination refusal
may retain a newly produced snapshot there. Only return zero authorizes the
page result. An earlier successful page result retained after a later refusal
likewise must not be treated as newly published data.

## Linux correspondence

The fixed reference is Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Its
[`getrusage` syscall](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c)
validates the `int who` selector, obtains the current task's accounting, then
copies the result to userspace. Consequently an invalid selector takes
`-EINVAL` precedence over an invalid destination. This coordinator keeps that
order by invoking the original selector before checking the destination.
The retained [UAPI resource layout](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/resource.h)
and [typed syscall declaration](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/syscalls.h)
remain the provider's references. Complete local copies and their identities
are listed in the ABI.

Linux's collector returns no component status. Refusals of malformed supplied
accounting or mapping descriptors are this component's dispositions; they do
not extend Linux's public error set. The ordinary page copy is guaranteed
complete under its stated allocation and ownership preconditions. It does not
model partial hardware faults of general `copy_to_user`.

## Ownership and integration boundary

All three roots must be live, fully allocated, mutually disjoint and stable
through the complete call. The caller holds exclusive serialized ownership of
the mutable roots. The numeric virtual base alone cannot establish which
physical page the buffer represents; the caller must already authenticate
that relation and keep the mapping writable. Byte publication is not an
atomic concurrent protocol.

The supplied SELF record remains a coherent group aggregate. CHILDREN contains
only the reaped aggregate and excludes the parent's current mm peak. THREAD
uses the calling thread's counters with the shared signal/mm RSS high-water
values required by the provider. This coordinator neither samples the
scheduler nor establishes the executing task's authority.

The new component supplies the ordinary mapped-page write step needed by a
future live syscall dispatcher. It leaves task ownership, faultable usercopy,
cross-page copies, architecture-specific compatibility layouts and default
syscall wiring as explicit integration work. Full Linux acceptance remains
HOLD. Native build and execution evidence is recorded separately; a source
author check alone contributes no native or guest executions.
