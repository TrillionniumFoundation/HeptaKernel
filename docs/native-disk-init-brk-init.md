# Initial heap state from accepted ELF load ranges

The ordinary HIA initializer `native_disk_init_brk_init` fills the existing
64-byte `HIABRK01` state from the current disk-init ELF load ranges and an
explicit resource byte ceiling. It closes the missing logical initialization
step between accepted ELF geometry and the existing heap plan/finish protocol.

The admitted initial break is **0x40008000**. The candidate heap address range
is **[0x40008000, 0x40048000)**, exactly 64 pages. These are numeric bounds:
the initializer does not reserve virtual space, authenticate physical owners,
allocate pages, create mappings, or install syscall 12. The original anonymous
mmap window **[0x40200000, 0x40240000)** is unchanged.

## Pinned Linux semantics

The reference is Linux **7.3.4**, commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, from the repository's
[Linux source lock](../compatibility/linux-source-lock.json).

In the pinned [fs/binfmt_elf.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/binfmt_elf.c),
the loader takes the maximum `p_vaddr + p_memsz` over the load segments,
adds the load bias, then sets both initial break fields to the page-aligned
result. This uses memory size, including BSS, rather than file size.
The later ET_DYN placement and break randomization paths are outside this
component's ET_EXEC, zero-bias, no-randomization profile.

The complete reference file is retained at
`tests/linux_reference/brk_locked/fs/binfmt_elf.c` with Git blob
`06d0df1053823eef18c714584d6215570c510cfd`, 58,434 bytes, and SHA-256
`4bd3f3734c2b1941fd9e43439ae3d0eb02d62f9d3044678afa9a29a069de25c6`.
The builder also binds the already retained
[mm/mmap.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mmap.c)
and
[arch/x86/include/asm/page_64.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/page_64.h).
It checks their complete byte lengths, Git blob identities, and SHA-256 hashes.

This is source-based semantic evidence. No pinned Linux kernel or Linux brk
syscall is executed by the ordinary host campaign.

## Interface and admission boundary

The export has five machine argument words:

```text
native_disk_init_brk_init(
    load_ranges: readbuf[32],
    state: mutbuf[64],
    resource_byte_limit: u64
) -> u64
```

Both roots must be fully allocated, stable, resident and disjoint from one
another and from active native frames. They have exact logical lengths; the
length check happens before any payload access. The state destination must be
fresh and unpublished. This initializer cannot be used to reset a live epoch.

The range input contains four little-endian unsigned 64-bit words:

| Offset | Meaning | Required value |
| ---: | --- | ---: |
| 0 | First PT_LOAD memory start | 0x40000000 |
| 8 | First PT_LOAD exclusive memory end | 0x40001000 |
| 16 | Second PT_LOAD memory start | 0x40004000 |
| 24 | Second PT_LOAD exclusive memory end | 0x40008000 |

These exact values match the current
[disk-init layout owner](../src/disk_init_elf_layout.hepta): its executable
segment has size 4096 and its data/BSS segment has size 16384. The source and ABI
of that layout owner are bound in the initializer's build receipt.

The caller must produce this record from the **same immutable image** after
both complete ELF admission and fixed layout admission succeed. Matching the
four numbers does not authenticate that provenance. This object does not parse
an executable and does not accept a caller's claim of physical ownership.

For the admitted record, HIA computes the maximum exclusive end, rounds it to a
4096-byte boundary, and derives a 262144-byte candidate arena. It checks rounding
and addition bounds and the existing four-level x86-64 scalar task limit.
The byte ceiling must lie in the inclusive interval
`[initial_break, arena_end]`. A ceiling equal to the initial break is valid
and admits no initial growth. The ceiling is checked at full 64-bit width.

A wrong root length returns full-u64 `-22`; a wrong profile or byte ceiling
returns full-u64 `-5`. These are private initialization protocol statuses.
Every refusal preserves the complete allocated input and output payloads.
Success returns zero, preserves every range byte, and writes every state byte.

## Published state

| Offset | Field | Initial value |
| ---: | --- | --- |
| 0 | Magic | Eight bytes `HIABRK01` |
| 8 | Version | 1 |
| 16 | Epoch | 1 |
| 24 | Minimum break | 0x40008000 |
| 32 | Current break | 0x40008000 |
| 40 | Resource byte ceiling | The admitted caller scalar |
| 48 | Candidate heap arena start | 0x40008000 |
| 56 | Candidate heap arena end | 0x40048000 |

This is the unchanged state format consumed by
[disk_init_brk_plan.hepta](../src/disk_init_brk_plan.hepta).
Its byte-granular requests and exact page spans remain separate operations.
The initializer does not duplicate or alter those exports.

All admission finishes before any state byte is stored. There are no imported
providers or fallible external operations during publication. Atomic
whole-record visibility, concurrent observation and reentrancy remain outside
the ordinary exclusive-caller contract.

## Qualification design

The standalone builder compiles the ordinary HIA source twice with an empty
PATH using the pinned, already qualified disjoint compiler, verifies identical
objects and ABI records, and links one closed native object through the
existing HIA admission gate. It binds the complete loaded text and measures
standalone stack use. No assembly wrapper or privileged entry is generated.

The host test calls the unchanged native entry through normal host calls using
fully allocated buffers. Its independent integer/byte model checks every
returned bit, every owned payload byte, and guard bytes around every root.
The campaign covers byte-ceiling page boundaries, all 256 single-bit changes to
the ordinary 32-byte range record, wrong logical lengths with sufficient actual
allocation, full-width ceiling refusals, and ordinary retries.

A separate composition portion feeds actual initialized state to the unchanged
original HIA plan and finish exports. It checks query, same-page, growth,
shrink and refusal results, including full-width nonzero backend outcome
scalars. A zero outcome in that composition is only a logical protocol input;
there is no physical backend or successful mapping receipt.

The retained gzip trace is reread against the complete seeded case inventory
and the independent models. Trace replay executes no additional native calls.
No source controls, mutated machine code, malformed executable image execution,
fault probes, protected mappings, trampoline, privileged instruction or guest
is part of this campaign.

## Reproduction

Use a fresh output directory for each command. The second build produces the
unchanged ordinary plan/finish component used only for buffer composition.

```sh
python3 -B tests/disk_init_brk_init_build_support.py \
  --core-compiler /path/to/native-compiler \
  --disjoint-compiler-dir /path/to/disjoint-compiler \
  --output /fresh/brk-init-component
python3 -B tests/disk_init_brk_plan_build_support.py \
  --core-compiler /path/to/native-compiler \
  --disjoint-compiler-dir /path/to/disjoint-compiler \
  --output /fresh/brk-plan-component
python3 -B tests/test_disk_init_brk_init.py \
  --native-report /fresh/brk-init-component/report.json \
  --plan-native-report /fresh/brk-plan-component/report.json \
  --output /fresh/brk-init-host
```

A PASS is an ordinary buffer qualification only. The exact-span backend,
shared physical owner accounting, page zeroing and publication, process
lifecycle binding, syscall routing and architectural return all require their
own evidence. Full Linux acceptance remains **HOLD**.
