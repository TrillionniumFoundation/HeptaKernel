# Ordinary HIA FS/GS request plans

This component prepares the four base arch_prctl operations for the current
4 KiB, four-level x86-64 profile. It supplies a private ordinary plan and a
read-only freshness validator. It does not install TLS, perform a syscall,
copy to a user address, change an MSR, or modify a live task.

The missing default syscall158 route, authoritative snapshot acquisition,
selector/base update terminal, task ownership and return integration remain
separate requirements. Full Linux acceptance remains **HOLD**.

## Fixed Linux semantics

The primary baseline is Linux7.3.4 at
[7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/commit/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).
Seven complete upstream files are retained under
tests/linux_reference/arch_prctl_locked. The ABI records every file's Git blob,
byte count and SHA256. Authoring recomputes each Git blob from its complete
bytes, including the non-ASCII comments. These are unexecuted reference
sources; the target object contains native HIA code only.

| Option | Value | Prepared behavior |
| --- | ---: | --- |
| ARCH_SET_GS | 0x1001 | Admit a full-width base below TASK_SIZE_MAX; clear the proposed user GS selector. |
| ARCH_SET_FS | 0x1002 | Admit a full-width base below TASK_SIZE_MAX; clear the proposed FS selector. |
| ARCH_GET_FS | 0x1003 | Plan an eight-byte copy of the authoritative full FS base. |
| ARCH_GET_GS | 0x1004 | Plan an eight-byte copy of the authoritative inactive user GS base. |

The syscall's option parameter is int: dispatch uses only its low32 bits.
The complete incoming option remains in the plan for freshness. The second
argument retains all64 bits. A SET base need not be mapped or aligned; zero
is accepted. Under this profile TASK_SIZE_MAX is
(1ULL<<47)-4096 = 0x7ffffffff000. Equality and larger values prepare -EPERM.
The highest canonical page is therefore excluded. A SET refusal preserves
the complete proposed prior state and requests no hardware application.

GET does not apply this SET range rule to the saved base. It retains the
complete authoritative unsigned-long value, including high bits. Its second
argument is only an opaque copy destination in this component. The planned
zero becomes a Linux success result only after a future owned copyout
actually succeeds; the actual copy can instead return -EFAULT. No memory
access is attempted through this numerical destination.

Other arch_prctl options return the internal NOT_HANDLED result. CPUID,
XCOMP, VDSO, LAM and shadow-stack options are not incorrectly collapsed into
an invented common errno. Their original Linux obligations remain open.

## Public ordinary ABI

The native disjoint profile exposes two functions, each using six machine
argument words:

| Entry | Inputs | Result |
| --- | --- | --- |
| native_disk_init_arch_prctl_plan | request read16, snapshot read32, plan mut160 | Internal preparation status |
| native_disk_init_arch_prctl_validate | request read16, snapshot read32, plan read160 | Internal freshness status |

All three roots must be valid, pairwise disjoint, fully allocated views.
Their exact lengths are checked before any payload access. Unsupported
options are identified before snapshot payload admission. Both selector
words must fit unsigned16. The two snapshot base words retain all64 bits.

| Internal result | Meaning |
| --- | --- |
| 0 | Plan prepared, or every serialized plan word validated |
| 1 | Option outside this component; output unchanged |
| -22 | Shape or snapshot-selector refusal; output unchanged |
| -116 | Read-only validation found a different plan; output unchanged |

These internal statuses are not syscall return values. In particular, a
prepared SET refusal has internal status0 and the planned Linux value-1.

The snapshot contains FS base, user GS base, FS selector and GS selector.
It must come from an authoritative hardware/task snapshot. With a nonzero
selector, a cached software base is not automatically the actual hidden
base. Exact byte equality supplies no independent task identity, locking,
physical ownership or concurrency guarantee.

## Complete plan layout

Every row is one little-endian64-bit word. Every160 bytes are initialized
on preparation and recomputed by validation.

| Word | Meaning |
| --- | --- |
| 0 | Version1 |
| 1 | Option normalized to low32 |
| 2 | Action: SET_FS1, SET_GS2, GET_FS3, GET_GS4 |
| 3 | Planned Linux result, conditional on any pending operation |
| 4–5 | Exact raw request words |
| 6–9 | Exact original snapshot words |
| 10–13 | Proposed base and selector words |
| 14–16 | GET destination, full value and byte count |
| 17 | Required MSR for admitted SET, otherwise zero |
| 18 | Hardware application pending |
| 19 | Copyout pending |

The FS plan names IA32_FS_BASE, 0xc0000100. The user GS plan names the
inactive IA32_KERNEL_GS_BASE, 0xc0000102, while the existing kernel callback
is active after SWAPGS. The active IA32_GS_BASE, 0xc0000101, is never selected.
Linux's GS selector load is a dedicated load_gs_index operation; a bare
selector load can disturb the active trusted kernel GS. A future terminal
must prove selector clearing and base update while preserving that trusted
descriptor. This ordinary plan is not such a terminal.

The validator binds the full request and snapshot, including raw option
high bits, and all twenty expected words. A changed snapshot cannot validate
an old plan merely because the requested operation leaves that field alone.
Freshness is over these supplied bytes only. A future coordinator must
establish exclusivity and revalidate any separately stored process identity.

## Native build and qualification

The existing released Core/disjoint compilers and unchanged capacity24
prelink gate admit a one-object, two-record, zero-relocation graph.
Both exports and every private text byte are bound to the original object
and linked library. Both exports receive separate complete stack
measurements under the unchanged 3x plus4096 reserve and 65536-byte
standalone capacity. This is not an integrated syscall-stack proof.

Only the ordinary word readers/writers are reused from the qualified callback
completion source. The author binds their original complete function bodies
and changes only their private function names. It emits HIA source; the
released native compiler emits every target instruction.

The host campaign is specified to make2780 ordinary calls:558 preparations
and2222 read-only validations. It covers all four operations, high option
bits, SET boundaries, opaque full-width GET values, valid/invalid selectors,
18 shape configurations, unsupported options, private snapshot sequences and
1664 single-bit data changes across the complete request/snapshot/plan.
Every declared view is backed by an allocation with an additional16-byte
tail and64-byte guards on both sides. No protected pages or invalid memory
probes are used.

A fresh seed, exact case inventory, before/after complete guarded bytes and
before-call/return journal are retained. Independent replay rechecks all
2780 observations without adding native calls. The loaded code and all
source/tool/object/report files are reread. These are authored requirements
until an actual host report and exact-source CI receipt record PASS.

No hardware TLS, Linux-reference execution, guest execution, architectural
return, process dispatch or whole-kernel completion is inferred from this
ordinary-data campaign.
