# Linux VM growth limit decision

`native_linux_may_expand_vm` implements the unsigned 64-bit numeric return
decision from the pinned Linux `may_expand_vm` function. It is a readonly HIA
component for the 4 KiB x86-64 page profile. It consumes one stable 64-byte
little-endian record and returns `u32` 1 for admission or 0 for refusal. Its
original link-views ABI uses two machine argument words, effects read/trap,
one export, no imports and no stores.

## Inputs and order

| Offset | Field | Unit |
| --- | --- | --- |
| 0 | `total_vm` | pages |
| 8 | requested `npages` | pages |
| 16 | `RLIMIT_AS` soft limit | bytes |
| 24 | `data_vm` | pages |
| 32 | `RLIMIT_DATA` soft limit | bytes |
| 40 | `RLIMIT_DATA` hard limit | bytes |
| 48 | result of `is_data_mapping_vma_flags` | Boolean encoded 0 or 1 |
| 56 | `ignore_rlimit_data` setting | Boolean encoded 0 or 1 |

The address-space limit is checked first. `total_vm + npages` wraps modulo
2^64, while the byte limit is shifted right by 12. Exceeding that limit
refuses admission even when the mapping is not a data mapping or the data
limit override is enabled. Equality is admitted.

After the address-space check, non-data mappings are admitted. For a data
mapping the component compares the wrapped `data_vm + npages` with the
soft data limit shifted right by 12. A sum at or below the limit is admitted.
When it exceeds the limit, Linux's zero-soft-limit exception permits the
request if the sum is at or below the shifted hard limit. Other over-limit
cases use the supplied `ignore_rlimit_data` Boolean.

The component keeps the pinned source's wrapping additions and floor shifts.
It adds no infinity shortcut, overflow rejection, saturation, page rounding
or soft/hard consistency restriction. Invalid record length or non-Boolean
fact encoding returns 0; those encodings are outside the Linux Boolean
input domain. A length refusal reads no record bytes. The independent model
must distinguish these interface refusals from Linux's numeric decisions.

## Source basis and caller obligations

The source basis is `gregkh/linux` commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, `mm/mmap.c`, lines 1348–1372.
Its complete original file is retained with the component. The Boolean return
projection excludes the kernel's `pr_warn_once` diagnostic, whose global
once-only state and message emission belong to later runtime integration.
The model separately records whether the pinned function reaches that branch.

The byte reader is the complete existing `brk_read_word` body with only its
function identifier renamed. Its inverse rename recovers the original bytes.
No compiler, effect rule, profile, validator, lock or interpreter is changed.

The caller must supply actual same-MM accounting, resource limits, VMA
classification and the real system override under appropriate synchronization.
A coherent synthetic record proves neither authority nor live accounting.
The existing 192-byte MM-policy payload has no `total_vm`, `data_vm` or
`RLIMIT_AS` fields; it is unchanged. This component adds no runtime hook and
does not claim that a producer for the new record already exists.

Placement, VMA overlap/merge, map-count and commit accounting, locked-page
population, actual mapping effects, process lifetime and complete Linux
acceptance remain separate requirements. Qualification records name the
exact authored source, ordinary model or original compiler outputs they
actually inspect. Full Linux acceptance remains HOLD.
