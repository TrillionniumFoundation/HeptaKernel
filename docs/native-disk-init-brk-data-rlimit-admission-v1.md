# RLIMIT_DATA admission before the existing brk planner

## Status and purpose

**SOURCE_ONLY_UNEXECUTED.** This component adds a read-only, supplied-value
admission boundary in front of the existing private brk planner. It preserves
the original planner and its ABI byte-for-byte. It does not install a Linux
syscall route, acquire a live task, change the break, allocate pages, or call
the planner or its finish function.

The fixed core cohort contains **7 files / 83,802 bytes**: four unchanged
provider files totaling 37,484 bytes and three new files totaling 46,318
bytes. The source manifest records base commit
`cc88bb00519d7ca606ee81295a527796768c4384`. This document is an additional
delivery document; it is not an eighth input to that frozen author cohort
and does not change the existing manifest or source-history bytes.

The completed work is source preparation, exact text derivation, integrity
checking, and full Git blob readback. The readonly author, Python parser,
project imports, typed HIA execution, numerical model, tests, compiler,
linker, decoder, library loading, native calls, and guest execution have
not been run for this new component. Source inspection does not establish
compiled acceptance, a stack bound, or runtime adoption.

## Exact source boundary

| Role | Path | Bytes | Git blob |
|---|---|---:|---|
| New HIA | `src/disk_init_brk_data_rlimit_admission_v1.hepta` | 12,297 | `9af188602afce267a7dfb9418dcb4cc89de6ef26` |
| New ABI | `compatibility/native-disk-init-brk-data-rlimit-admission-v1-abi.json` | 13,709 | `58232df858fb88be82ed8dacc09f451a57bde34c` |
| New readonly author | `tools/author_disk_init_brk_data_rlimit_admission_v1.py` | 20,312 | `53745b7a0955dc0409670bc195ac9b7554723018` |
| Unchanged planner source | `src/disk_init_brk_plan.hepta` | 23,253 | `8e21f07008993d3a0522e86b69d9a23bc49e0f21` |
| Unchanged planner ABI | `compatibility/disk-init-brk-plan-abi.json` | 8,553 | `98488b3cd8f1dc1740e8c037fdeac8f939b8187e` |
| Unchanged numeric provider | `src/linux_data_rlimit.hepta` | 1,020 | `cf52520d9009ef40ffa6ebae8b4021a3a642f270` |
| Unchanged numeric ABI | `compatibility/linux-data-rlimit-abi.json` | 4,658 | `fc6c86ad6656d093cadca9bbce75b5b03971b1d4` |

The new HIA has five functions, 25 blocks, 176 instructions, and no store
instructions. It contains the complete existing `brk_valid_state` and
`brk_read_word` bodies under new identifiers. The derivation record retains
the original and derived bodies and their exact inverse substitutions.
The original files above are not edited.

The scalar remains an import of
`native_linux_check_data_rlimit(rlim_cur, requested, mm_start_brk,
mm_end_data, mm_start_data)`. The new source neither inlines an altered
arithmetic model nor imports the planner's public entry points.

## ABI and resident views

The intended target is little-endian x86_64 LP64 using the existing
`hepta.hia.program.disjoint.v1` profile:

~~~text
native_disk_init_brk_data_rlimit_admit_v1(
    state: readbuf,
    capture: readbuf,
    requested: u64
) -> u64
~~~

The declared parameter codes are `[6, 6, 1]`, with read/trap effects
(effect bits 10). They expand to five physical argument words in this
order:

~~~text
state_pointer, state_length_u64,
capture_pointer, capture_length_u64,
requested_u64
~~~

The result is the complete u64 return carrier. A future observer must
retain that complete value rather than truncate it to a boolean or errno.

The state view must have exactly 64 bytes; the capture view must have
exactly 160 bytes. Both full unsigned lengths are checked before any
payload access. Oversized lengths, including lengths with the high bit
set, are shape refusals rather than accepted prefixes. A valid length
does not make a NULL, inaccessible, or unstable pointer valid. Invalid
length with a NULL pointer can be a future no-access witness; full-length
NULL is outside the resident-view contract.

All loads are byte-based, so the HIA input views do not require an
eight-byte-aligned address. Both views are read-only and may overlap,
including a state view that points directly at capture offset 96.
Their complete payloads must stay stable for the call. The HIA effects
and zero-store property are source properties; physical read-only
mappings and actual byte preservation remain future native observations.

## Existing private state and Linux min_brk

The 64-byte state remains the existing planner's private record:

| Offset | Field |
|---:|---|
| 0 | Magic `HIABRK01` |
| 8 | Version |
| 16 | Epoch |
| 24 | Minimum break |
| 32 | Current break |
| 40 | Resource byte ceiling |
| 48 | Heap arena start |
| 56 | Heap arena end |

The inherited validator retains the original nonempty, page-aligned,
bounded arena and the order:

~~~text
arena_start <= minimum_break <= current_break
            <= resource_byte_limit <= arena_end
~~~

It also retains the existing positive epoch, arena start of at least one
page, arena capacity of at most 262,144 bytes, and original x86_64 task
bound. These constraints define this private state domain. They are not
a new statement that every Linux brk state fits that domain.

In particular, **state.minimum_break preserves the old private state's
meaning and restrictions**. The new component does not derive the real
Linux `min_brk`, inspect `CONFIG_COMPAT_BRK`, read
`current->brk_randomized`, select an ELF heap, or implement ASLR.

At the pinned Linux source, `min_brk` starts as `mm->start_brk`.
With `CONFIG_COMPAT_BRK`, a task for which `brk_randomized` is false
instead uses `mm->end_data`. A future integrating caller must select
that actual minimum, establish its correspondence with the private
`minimum_break`, and satisfy the original state domain. If it cannot do
so, this component does not authorize substituting a convenient minimum
or relaxing the old validator. The capture's separate `mm_start_brk`
word is an argument to the data-limit calculation; it does not silently
replace state.minimum_break.

The word at state offset 40 remains the old independently authenticated
absolute byte ceiling. It is not overwritten with `rlim_cur` and is
not asserted equal to Linux RLIMIT_DATA.

## Caller-supplied capture and binding

All capture words below are little-endian u64 values, except the final
byte image:

| Offset | Field | Required meaning |
|---:|---|---|
| 0 | Magic | `HIARLD01`, raw value 3544408001328793928 |
| 8 | Version | 1 |
| 16 | Captured PID | 1 through 2,147,483,647 |
| 24 | Captured incarnation | Nonzero full u64 |
| 32 | Captured limit generation | Nonzero full u64 |
| 40 | Expected PID | Equal to captured PID |
| 48 | Expected incarnation | Equal to captured incarnation |
| 56 | Expected limit generation | Equal to captured limit generation |
| 64 | `rlim_cur` | Complete raw u64 |
| 72 | `mm_start_brk` | Complete raw u64 |
| 80 | `mm_end_data` | Complete raw u64 |
| 88 | `mm_start_data` | Complete raw u64 |
| 96–159 | Captured brk state | Exact image of all 64 bytes of the separate state view |

The target compares all three identity/generation pairs and every byte of
the captured state image. Matching values prevent a mismatched capture
from being admitted; matching in-band fields do not authenticate their
origin.

The integrating caller must obtain and authenticate the actual task,
RLIMIT_DATA value and generation, geometry, reserved arena, and state.
It must keep them coherent from capture through this admission and any
later original planning and commit. That real acquisition, lock,
exclusive-ownership and concurrency contract is not implemented here.
Neither borrowed views nor repeated byte comparisons establish an
atomic snapshot.

An incarnation or limit generation of UINT64_MAX is valid for this
read-only boundary. The component does not increment or consume either.
The old planner's own epoch-exhaustion behavior remains independent.

## Decision order and full-width arithmetic

The source performs these steps in order:

1. Check both exact view lengths before any payload load.
2. Validate the existing private state with the complete inherited validator.
3. Check capture format and the domains of the captured identity fields.
4. Match captured versus expected identity/generation and the complete state image.
5. If requested is below state.minimum_break, return minimum refusal.
6. Otherwise call the unchanged numeric RLIMIT_DATA provider once.
7. Map its exact success or exact full-u64 ENOSPC result to the private decision.

For a finite limit, the original LP64 numeric relation is:

~~~text
used = ((requested - mm_start_brk)
        + (mm_end_data - mm_start_data)) modulo 2^64

data-limit refusal =
    (rlim_cur < UINT64_MAX) and (unsigned used > rlim_cur)
~~~

Equality with the limit is admitted. UINT64_MAX represents the original
infinite limit. Subtraction and addition keep their unsigned wrap; the
new boundary adds no signed reinterpretation, saturation, checked-add
refusal, geometry normalization, or low-32-bit truncation.

This check precedes any page alignment, same-page shortcut, or shrink
decision in a future composition. In the pinned Linux source the
data-limit check is deliberately before the old/new aligned-break
comparison. The new component performs none of those planner operations
itself. A decreased finite limit can therefore refuse a request even
when that request would otherwise be a shrink or a same-page change.

Within the admitted private state domain, requested zero is below the
positive minimum and yields minimum refusal. The caller can consequently
return the old break without invoking planner or finish for this query
case. This does not change the old planner's own existing query contract.

## Private result protocol

| Complete u64 value | Private decision | Caller consequence |
|---|---|---|
| 0 | PROCEED_TO_EXISTING_PLANNER | This added boundary admitted the values. The old planner still decides its own ceiling, arena, epoch and transaction conditions. |
| 1 | MINIMUM_REFUSED | Return the prior break; do not call planner or finish. |
| 2 | DATA_LIMIT_REFUSED | The original numeric provider returned ENOSPC. Return the prior break. |
| 18446744073709551594 | CAPTURE_SHAPE_OR_FORMAT_ERROR, private -22 | Reject the input contract. |
| 18446744073709551611 | INTEGRITY_ERROR, private -5 | Reject noncanonical state or an impossible scalar status. |
| 18446744073709551605 | STALE_BINDING, private -11 | Reject identity, generation or state-image mismatch. |

**Private zero is only permission to proceed to the old planner.** It is
not a successful Linux brk result, a backend-success receipt, a changed
break, or authorization to call finish with a fabricated successful
backend outcome.

The three private error carriers are not Linux brk syscall errno
results. At the pinned Linux refusal path the syscall restores and
returns the prior break. A future integration must preserve that
architectural behavior while handling its private contract errors
separately. It must also preserve the old planner/finish transaction
and backend requirements.

## Exact Linux basis

The immutable upstream repository is
[`gregkh/linux`](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d),
commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

| Original file | Bytes | Git blob |
|---|---:|---|
| `include/linux/mm.h` | 172,434 | `dd09c438fa23ec8d3980ece2e8d833a3c5598f48` |
| `mm/mmap.c` | 51,299 | `4bf26b0f1e6e36dc089cfa8abd90b015a943fd77` |

The selected regions are the complete
[`check_data_rlimit` definition, lines 4221–4233](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/mm.h#L4221-L4233),
the [minimum/data-limit/alignment sequence, lines 130–159](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mmap.c#L130-L159),
and the [old-break refusal path, lines 212–215](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mmap.c#L212-L215).
The ABI retains their exact source text, byte offsets, lengths and SHA256
identities. Both whole files are retained in the preparation history.

These passive originals and selected regions establish the source
basis. They do not constitute a standalone C preprocessing closure or
an executed C reference. The new HIA delegates the numeric check to the
existing fixed HIA scalar provider.

## Readonly author and planned verification

The prepared source-check command, which has not been run, is:

~~~sh
/usr/bin/python3.12 -I -S -B   tools/author_disk_init_brk_data_rlimit_admission_v1.py --check
~~~

The author accepts an explicit `--root`. Both its default invocation
and `--check` perform readonly checking; it does not write generated
source. Its `source_paths()` cohort is the seven files above. It
checks regular, single-link files without following the final symlink,
pins the original providers and new HIA/ABI bytes, reproduces the two
complete renamed functions and the complete new HIA text, checks
textual names and source structure, and compares all source identities
before and after checking. Actual observed file modes belong in that
future report; this preparation only declares the repository modes.

The prepared verification plan has 18 cases covering limit equality,
one-byte excess within a page, decreased-limit shrink, infinite limits,
full-u64 values, minimum/query handling, old-ceiling independence,
terminal generation, all binding fields, complete state-image mismatch,
format and shape refusals, and readonly aliasing. None is an observation
of a model, HIA VM, compiler or target run.

The ABI's future link plan records two objects, three ABI records,
`rel32_calls=1`, and two exports to prove. **Here rel32_calls=1 denotes
one cross-object source call site to the unchanged numeric provider.
It is not a measured machine CALL count, relocation count, or executed
linker result.** Future object inspection must determine and bind the
actual machine-level structure.

That proposed link contains the new admission source and the numeric
provider; it does not contain the original planner object. Both actual
exports and the complete linked call graph would need independent
decoding and stack proof under the unchanged 65,536-byte primitive
policy before any applicable native qualification. No stack result is
claimed by this source plan.

Further actual work must separately establish the chosen compiler and
complete native source/tool closure, exact linked ABI and machine
structure, full-width return observations, complete input-owner and
guard observations, readonly/protected behavior, and failure-record
retention. Later composition with the original planner and real Linux
task state has its own acquisition, locking, backend and runtime-stack
obligations. Whole-kernel or default-runtime adoption cannot be inferred
from this leaf's future result.

## Preparation records and inventory

| Record | Git blob | Bytes |
|---|---|---:|
| Seven-source manifest | `cfa28cf992d17260f1151e53465a6bffdd3c652d` | 5,181 |
| Complete source history | `9fa339c120d990ffa95322a2886cff61cf9a4fdb` | 410,626 |
| Exact function derivation | `fc5fa3c677a50292bd0558623648547b5dec8b6e` | 16,390 |
| Unexecuted verification plan | `0d7e59f210092eab0b44bb70c1330aff69302b48` | 7,172 |
| Preceding source-gap audit | `3e293051d4f55fd67f899124e43f57d6995fc118` | 12,849 |

The manifest schema is
`heptakernel.disk-init-brk-data-rlimit-admission-v1.source-manifest.v1`.
Each `files` row contains `path`, `bytes`, `sha256`, `git_blob`,
`mode` and `role`. The rows distinguish four unchanged providers from
three new source-only files. Other fields retain the author read order
and prepared argv, passive upstream identities, evidence identities,
component scope, review scope and zero-execution status.

The history schema is
`heptakernel.disk-init-brk-data-rlimit-admission-v1.source-history.v1`.
It has 20 members totaling 381,736 unencoded source bytes. Every member
contains `path`, `role`, `bytes`, `sha256`, `git_blob` and the
complete UTF-8 `text`. Its membership is seven canonical sources, two
whole upstream originals, four preparation records, and seven author
fragments. The history's 410,626-byte JSON serialization includes the
metadata and JSON escaping; it is not the same count as the logical
member bytes.

A suggested publication directory for those existing evidence blobs is:

~~~text
validation/native-disk-init-brk-data-rlimit-admission-v1-20261230/
  source-preparation-r1/
    source-manifest-r1.json
    source-history-r1.json
    derivation-r1.json
    verification-plan-r1.json
    non-dirent-source-audit-r1.json
~~~

This directory listing is a delivery proposal, not a claim that a ref
has been updated. The existing history does not embed itself or this
later Markdown document. Publishing the document separately preserves
all seven-source and 20-member record identities.

## Supplied-value reference and literal-case increment

The core above was published at
[3c1d34995b1bcf0d58a73fdf477e51e6ed2bdee6](https://github.com/TrillionniumFoundation/HeptaKernel/commit/3c1d34995b1bcf0d58a73fdf477e51e6ed2bdee6).
Its full publication readback is retained in source-preparation-r1/publication-readback.json.
The original seven-source manifest remains byte-for-byte unchanged.

Two later files provide finite value semantics and concrete literal expectations:

- [disk_init_brk_data_rlimit_admission_v1_reference.py](../tests/disk_init_brk_data_rlimit_admission_v1_reference.py)
- [disk_init_brk_data_rlimit_admission_v1_cases.json](../tests/disk_init_brk_data_rlimit_admission_v1_cases.json)

The separate value-source-r1 manifest fixes **9 files / 141,149 bytes**:
the unchanged seven-file core plus 14,294 bytes of reference source and
43,053 bytes of case data. It is not a native build closure.

The pure Python reference has no imports, I/O, CLI or launcher. It expresses
the original unsigned relation using integer arithmetic and modulo 2^64,
and separately models the private shape/state/capture/binding/minimum order.
Its case decoder only constructs immutable value inputs and reads literal
expectations; it does not execute the reference.

The data has **18 plan families and 144 unique subcases**: 142 literal
admission expectations and two explicit ModelDomainError expectations for
unavailable required values. Coverage includes equality and one-byte excess,
high32 finite limits, both subtraction wraps and addition wrap, same-page
and lowered-limit shrink ordering, full terminal counters, all 64 captured
state bytes, every state predicate, refusal precedence and a future overlap
layout declaration.

All these entries remain **UNEXECUTED**. Static independent review checked
the source correspondence, literal arithmetic explanations, input metadata,
complete identities and case inventory. It did not import or run the reference,
expand cases, execute HIA, observe real input access, or establish a stack bound.
None and equal immutable bytes are value-model descriptions; they are not
native NULL, protection or alias evidence.

The separate source manifest, derivation, independent reference/case reviews
and publication provenance are under:

    validation/native-disk-init-brk-data-rlimit-admission-v1-20261230/value-source-r1/

The author-time PENDING_ROOT_REVIEW fields are retained as historical preparation
metadata. Independent root review is recorded separately, without changing the
frozen source or claiming an executed acceptance gate.
