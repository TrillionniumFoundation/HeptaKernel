# Supplied-value times(2) projection in HIA

## Delivery and current qualification

The new component implements the resident-buffer value projection for x86_64
syscall 100. It consumes a caller-supplied accounting owner, full-width jiffies
and HZ; it produces four tms words and a separate raw clock result.

**Native component qualification completed — 2027-01-01.** The complete
unchanged HIA times caller and CLOCK64 provider compile, pass native object
admission, link and execute as one ordinary-buffer graph. The retained final
campaign contains 491 correct-subject calls and six calls across five separately
compiled incorrect graphs. All five complete exports pass the existing stack
policy: the correct graph requires at most 31,984 of 65,536 bytes; the largest
incorrect graph requires 32,080 bytes.

[Complete native evidence](../validation/native-task-times-values-v1-20270101/README.md)
retains original builds, complete byte observations, guard-page calls, failed
preliminary attempts and audited saved replay. Real current-task acquisition,
faultable usercopy and syscall routing remain separate integration work. The
December 30 source/ABI/reference and fixed literal files keep their original
preparation identities and historical status fields.

| New file | Bytes | Git blob |
|---|---:|---|
| src/task_times_values_v1.hepta | 17,974 | e74670af1fd8fb9848060e380ed2aa15657cfe5f |
| compatibility/native-task-times-values-v1-abi.json | 9,009 | 5a4a660db14bf598e2dd3ee703354739ba36d504 |
| tools/author_task_times_values_v1.py | 27,557 | 3311512512c60ef0d72e789ed9df10767e809493 |

The frozen cohort has **44 source files / 435,567 bytes**. Its 41 fixed author
inputs total 381,027 bytes, including the newly retained 278-byte Linux
include/uapi/linux/times.h. The other three files are the new HIA, ABI and author.
The 40 pre-existing inputs retain their exact bytes.

The HIA contains nine functions, 45 blocks and 299 source instructions. One
public function is new; seven complete accounting-owner helpers and one
complete unsigned divider are retained under identifier changes only. Their
original and derived bodies, and both HIA/ABI drafting revisions, are retained
in the preparation history. These textual counts do not establish compiled
stack or machine-instruction counts.

## Resident ABI

The public symbol is native_task_times_values_v1(request:readbuf,
owner:readbuf, output:mutbuf) -> u64, with read/write/trap effects and six
physical argument words. The output must be disjoint from both read roots;
all consumed read roots must stay stable for the call.

The request has exactly 64 bytes, containing eight little-endian u64 words:

| Offset | Field | Meaning |
|---:|---|---|
| 0 | Version | Exactly 1 |
| 8 | PID | Supplied accounting handle |
| 16 | Incarnation | Supplied accounting handle |
| 24 | Expected revision | Supplied accounting handle |
| 32 | Syscall number | Exactly full-u64 100 |
| 40 | Jiffies | Full u64 value for CLOCK64 |
| 48 | HZ carrier | Provider normalizes low32, then requires 12 through 12287 |
| 56 | tms requested | Exactly 0 or 1, normalized by the caller |

The presence field is not a pointer. Its precise 0/1 domain prevents a
noncanonical high-bit carrier from silently selecting a path. The full syscall
number is compared without truncation.

The output has exactly 40 bytes:

| Offset | Result word |
|---:|---|
| 0 | tms_utime |
| 8 | tms_stime |
| 16 | tms_cutime |
| 24 | tms_cstime |
| 32 | Raw clock return data |

The function result is a private status. The word at output offset 32 is raw
return data and is not classified as an errno. For example, the fixed CLOCK64
provider at HZ 100 preserves an all-one jiffies word as clock data while the
private status is zero.

Exact lengths are checked before payload access. Length checks alone do not
make inaccessible pointers safe; these are resident-buffer contracts.

## Null and non-null behavior

With presence zero, the component does not inspect the owner length, owner
payload or accounting handle. It only uses the supplied jiffies/HZ values to
write the last eight output bytes on success. The first 32 bytes remain
unchanged. Thus an unused accounting view is not made a prerequisite for the
null-tbuf value path.

With presence one, the owner must be exactly 328 bytes and satisfy the existing
complete accounting-owner canonical-state rules. The inherited request-handle
admission checks PID, incarnation and revision. The existing SELF and THREAD
records must match. This retains the provider's private state domain; it does
not establish that arbitrary real Linux thread-group state has been acquired
or fits that domain.

The four unsigned nanosecond values are taken from owner offsets 80, 88, 168
and 176. Each is converted at USER_HZ 100 by:

    clock_units = floor(unsigned_nanoseconds / 10000000)

The complete 64-round divider is retained from the clock provider. It receives
a positive divisor of 10,000,000, so its remainder stays below that divisor and
the checked shifts stay within 0 through 63. The source review establishes
the arithmetic relation for the supplied full-u64 values. It does not count
as a target execution result.

All four CPU-time conversions occur before the external CLOCK64 conversion.
After CLOCK64 succeeds, four bounded word writers publish the tms fields.
Every normal refusal leaves all 40 output bytes unchanged. No concurrent
atomic publication is claimed; the caller must retain exclusive accounting
serialization and output access. The owner itself is never modified, and a
matching full UINT64_MAX revision is readable without being incremented.

| Private status | Meaning |
|---|---|
| 0 | Supplied-value projection succeeded |
| -22 in the full u64 carrier | Invalid shape, version, presence or normalized HZ |
| -38 in the full u64 carrier | Unknown full-width syscall selector |
| -5 in the full u64 carrier | Noncanonical owner |
| -11 in the full u64 carrier | Stale accounting handle |

These private contract errors are distinct from Linux usercopy EFAULT.

## Clock conversion and source basis

The only external HIA operation is
native_linux_jiffies_64_to_clock_t_hz_v1 from the exact retained
src/linux_jiffies_clock_hz_v1.hepta, blob
b6f2cb722ae43451b29f73c9b4bd9fd2fecebeef. It is the CLOCK64 operation;
the word-jiffies conversion is not substituted.

For H = low32(raw_HZ), the provider retains the original configured-HZ
conversion, with T = floor((1000000000 + floor(H/2))/H). Its multiplication
wrap and division order remain fixed. General TICK behavior computes
floor(((J*T) modulo 2^64)/10000000). Exact-TICK behavior follows the
original HZ/USER_HZ branches. HZ 100 is the identity case. Within the admitted
range, HZ greater than 100 makes 0 < T < 10000000, so the exact-TICK
greater-than branch is unreachable; it is retained as part of the provider
source and must not be assigned a fabricated reachable test.

The locked upstream baseline is
[gregkh/linux at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).
The full originals remain in the source history:

- kernel/sys.c: do_sys_times and SYSCALL_DEFINE1(times), including null-tbuf
  selection, the four conversions, copy_to_user, successful-syscall-return
  handling and actual get_jiffies_64 sampling.
- kernel/time/time.c: complete nsec_to_clock_t and jiffies_64_to_clock_t.
- include/uapi/linux/times.h: original field order and license header.
- arch/x86/entry/syscalls/syscall_64.tbl: syscall 100 maps to sys_times.
- The retained clock source lock supplies its 29 original dependency files.
  The pinned GCC implementation documentation and existing disjoint toolchain
  lock remain passive inputs; no new standalone C or native closure is claimed.

Actual Linux obtains adjusted thread-group CPU time and reaped-child counters
from current, performs usercopy when requested, marks successful return state,
then samples jiffies. This component receives values already supplied by its
caller. A future integration must establish those acquisitions and their
ordering, fault handling, configured HZ, architectural state and task identity.

## Source author, review and remaining gates

The source author is read-only: default and --check perform the same identity
and derivation checks, while generate returns a string. It uses stdlib source
reads and verifies the exact r2 HIA and ABI. No candidate source is imported
or evaluated by the preparation process.

The author declares 44 source paths. Its check reads and hashes 41 fixed
inputs plus the HIA and ABI: **43 payloads**. The author itself is the 44th
path and must be fixed by an external manifest before importing it. The
author's Path.read_bytes access does not replace an outer frozen-file,
ownership, mode and before/after integrity check.

The first HIA draft used discarded non-unit writer results. Static review
requested evidence for that grammar. The final revision uses four distinct
explicit u32 bindings, matching retained provider syntax. The four exact
replacement windows add 80 bytes; the ABI changes only its source identity.
No parser or compiler ran during that source preparation. The subsequent native campaign retains its actual compiler outputs.

Preparation evidence is stored under:

    validation/native-task-times-values-v1-20261230/source-preparation-r1/

It includes the 44-source manifest, complete source history, full function
derivation, exact drafting delta, preparation record, independent HIA/ABI
review, independent author review and publication provenance. The core
review is 4a62075c1c15e95efd9e7424ed63348f308efa9b; the author review is
7d6320a6a98df00a1dfdb17b17cc740b3d63611a.

Finite reference and case material remains a separate increment. The native
campaign now checks the unchanged source author, typed native objects, the
six-record/two-relocation ABI graph and complete decoded stack bounds under
the existing 65,536-byte policy, multiplier 3 and reserve 4,096. Real current-task
acquisition, faultable usercopy, syscall routing and default-kernel integration
remain open work.

## Supplied-value reference and concrete byte cases

The core delivery was published at
[700e28285ad3b3080711c2364e6330c3ae141ac1](https://github.com/TrillionniumFoundation/HeptaKernel/commit/700e28285ad3b3080711c2364e6330c3ae141ac1).
The original 44-source manifest and complete preparation history are unchanged.

The separate value increment adds:

- [task_times_values_v1_reference.py](../tests/task_times_values_v1_reference.py):
  8,091 bytes, four pure value functions and only the stdlib struct import.
- [task_times_values_v1_boundary_cases.json](../tests/task_times_values_v1_boundary_cases.json):
  181,017 bytes of complete concrete request, owner, prior-output and expected-output bytes.

Its source cohort has **46 files / 624,675 bytes**, consisting of the unchanged
44-file core plus these two files. This is a source inventory, not a native
tool/build closure or an executed acceptance report.

The **94 literal cases** contain 40 expected successes, 24 EINVAL, 5 ENOSYS,
19 EIO and 6 EAGAIN expectations. The fixed preparation JSON retains null observed_result values and its
historical UNEXECUTED labels; the separate native journal records all 94 actual results. They cover null-owner bypass, exact shapes, full-width
selector/presence/handles, low32 HZ normalization, CPU-time boundaries, the
CLOCK64 wrap order, canonical owner fields, complete SELF/THREAD agreement
and readable terminal revisions. The unreachable exact-TICK HZ>100 arm has
an explicit empty reachable-case list and mathematical explanation.

The independent reference uses integer division for the CPU values and retains
the original wrap-before-divide CLOCK64 formulas. It does not call the HIA
divider or import the old oracle. Complete private status is separate from
the output clock word. Prior bytes are preserved on ordinary refusal, and
the null selection preserves the complete tms prefix.

Static independent review checked the reference source, all ten bound source
identities, all 94 cases, literal arithmetic explanations, 157 declared input
word edits and every complete output encoding. It did not import or run the
reference, invoke a semantic JavaScript translation, or produce a model/test
pass. None is an absent Python value, not a native NULL pointer; this material
does not establish payload-access traces, physical aliasing or protections.

The compact derivation, source manifest, separate independent reference/case
reviews and publication provenance are retained under:

    validation/native-task-times-values-v1-20261230/value-source-r1/

The native campaign compares real observations with all these fixed literal
expectations and retains its failures. Current-task accounting, usercopy,
architectural return handling and actual syscall100 adoption remain open
integration work.


## Native execution and saved replay

The final campaign compiles each complete object twice with the locked
disjoint compiler and an empty PATH. Each of the six graphs passes the
existing native 24-object admission gate using the same sealed object bytes
subsequently supplied to the linker. Full linked text, both caller relocation
sites, all six ABI records and all five exports are checked. The CLOCK64
provider retains its other three complete public operations.

| Actual final-campaign calls | Count |
| --- | ---: |
| Fixed literal byte cases | 94 |
| Full-width value/HZ profile grid | 91 |
| Seeded independent integer/byte comparisons | 256 |
| Calls retaining the same request, owner and output allocations | 16 |
| Real read-only, guard-page and inaccessible-pointer calls | 34 |
| Calls to compiled incorrect graphs | 6 |
| Total component calls | 497 |

Ordinary calls retain complete actual before/after byte envelopes for all
three roots, including both guards. Saved replay checks every read-only byte,
every output byte and every guard byte. Protected calls also retain their actual
read-only payloads and test both active boundary orientations. They include an
inaccessible accounting owner with the nominal 328-byte extent, a literal
null owner pointer with an all-one extent on the null-tms path, and shape
refusals before inaccessible payload access. These are resident-buffer
admission checks. They do not supply Linux faultable-usercopy semantics.

The incorrect graphs change the CPU divisor, child-field selection, full-width
syscall comparison, null-tms branch and provider return status. Each has an
independently specified wrong-result expectation. The last provider returns
exactly 4,294,967,296 without stores; both caller paths preserve that complete
status and every output byte. The final caller and provider sources, their
authors, ABI files, mathematical reference and 94 literal fixtures are unchanged.

The 24 component compiler invocations cover six complete two-object graphs.
The admission gate has its own six builds and calls; these are excluded from
the 497 component-call total. Complete call-graph stack analysis covers every
export in every graph. These component bounds must be recomputed when the
graph is integrated into a larger runtime.

Run a fresh campaign with the repository's already qualified compiler paths:

```sh
LC_ALL=C LANG=C python3 -B tests/test_task_times_values_v1_native.py \
  --core-compiler /absolute/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/disjoint \
  --output /absolute/new-times-campaign
```

The saved verifier performs no compilation, library loading or target calls:

```sh
LC_ALL=C LANG=C python3 -B tests/test_task_times_values_v1_native.py \
  --replay /absolute/new-times-campaign/report.json
LC_ALL=C LANG=C python3 -B tests/test_task_times_values_v1_saved.py \
  --report /absolute/new-times-campaign/report.json \
  --output /absolute/new-times-saved-check
```

The second command blocks loaders and target/compile entry points and audits
every allowed static objdump process. Eight saved-data corruption controls
recompute their changed sidecar hashes before checking semantic rejection:
full-width status, clock bytes, the raw read-only envelope, missing calls,
retained-state continuity, protected-boundary identity, truncated provider status
and a failed admission code. All eight are rejected.
The original source and evidence paths remain required by the saved report.
The complete archive maps each original path to its retained member.
