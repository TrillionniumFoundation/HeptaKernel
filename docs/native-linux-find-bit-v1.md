# Bounded Linux find-bit source candidate

This candidate supplies four one-bitmap searches from Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`: next set bit and next zero bit,
each with an explicit 32-bit or 64-bit unsigned-long numeric profile. Offset
zero provides a first-search result. No complete bitmap, cpumask, ffs/fls,
first/last/nth or multi-bitmap subsystem qualification is claimed.

## Fixed definitions

The complete original files are pinned under
`tests/linux_reference/find_bit_locked/`. The main definitions are
[`lib/find_bit.c`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/find_bit.c)
and
[`include/linux/find.h`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/find.h).
The source lock records 24 whole files and ten exact definition regions,
including `FIND_NEXT_BIT`, its two selected wrappers, the header's constant-size
branches, `generic___ffs`, the first-word mask and word-size/type mask definitions.
There is no `include/asm-generic/bitops/find.h` dependency.

The generic algorithm first returns size when offset is at or beyond size.
Otherwise it masks bits below the offset in the first word, skips zero
candidate words and scans only a nonzero word. A candidate in padding bits
of the final word is clamped to size. The header's `small_const_nbits` path
requires `1 <= size <= BITS_PER_LONG`; masking both ends gives the same search
result. A size of zero reaches the no-load return path.

## Ordinary view ABI

| Export | Numeric word | Search |
| --- | --- | --- |
| `native_linux_find_next_bit32_v1` | 32 bits | Set bit |
| `native_linux_find_next_zero_bit32_v1` | 32 bits | Zero bit |
| `native_linux_find_next_bit64_v1` | 64 bits | Set bit |
| `native_linux_find_next_zero_bit64_v1` | 64 bits | Zero bit |

Each export takes `(captured:readbuf, raw_size:u64, raw_offset:u64,
output:mutbuf)`, six flattened register words with parameter codes
`[6, 1, 1, 7]`. It returns a status u64 and has effects
`read, write, trap` (mask 14). Four ABI records occupy `32 + 4*320 = 1312`
metadata bytes. No compiler, profile, loader or machine limit is changed.

Captured words are explicitly little-endian 4-byte or 8-byte values. The
32-bit profile normalizes each raw scalar modulo 2^32; the 64-bit profile
retains the complete raw u64. This is a numeric adaptation carried by the
ordinary x86-64 ABI, not a claim to execute a 32-bit machine ABI. Captured
input and mutable output are stable, resident and disjoint allocations.

Admission is ordered:

1. Output must contain exactly eight bytes; malformed output refuses before
   any captured load or output store.
2. Captured input must contain at most 4096 bytes. Empty input is allowed.
3. Size and offset are normalized to the selected word width.
4. Offset at or beyond size publishes size without loading captured input.
   This includes large full-width sizes that require no search.
5. Other calls require size at most 32768 and at least
   `ceil(size/W)*(W/8)` captured bytes. The complete final word is required.
6. Search reads complete words in ascending byte order and publishes all
   eight little-endian result bytes only after successful admission.

Success returns zero. Admission refusal returns raw u64
`18446744073709551594` (the encoding of -EINVAL) with the entire output
allocation unchanged. The original Linux functions return a position; the
status/output split and captured-view limits are explicit typed boundary
conditions. They do not assign behavior to an invalid C pointer or model
fault handling, concurrent mutation, live kernel memory or allocation.
Eight byte stores are not advertised as a hardware-atomic publication.

## Source, oracle and bounds

The actual HIA contains four call-free functions, 88 blocks and 636
instructions. Per-export counts in table order are 21/143, 21/145, 23/173
and 23/175. Every function has globally unique SSA definitions. The
interpreter is an eleven-edit whole-file derivative of the pinned
kstrtobool interpreter; its five general parsing/value helpers are
unchanged. Its source bounds are 65536 bytes, 1024 lines, at most 32 blocks
per function and 16 instructions per block. Actual blocks contain at most
15 instructions.

The execution bounds are 65536 instructions, 8192 block visits and one
frame. With W the selected width, k the number of captured words loaded
and m the trailing-zero count in a nonzero candidate, the search cost is:

- Per-word cost C is 47/49 for 32-bit set/zero and 77/79 for 64-bit set/zero.
- A hit uses `C*k + 82 + 8*m` instructions and
  `(W/16 + 4)*k + 11 + 2*m` blocks.
- A miss uses `C*k + 77` instructions and
  `(W/16 + 4)*k + 9` blocks.
- The no-load successful path uses 58 instructions.
- Shape, capture limit, searched-size limit and incomplete-word refusals
  use 6, 10, 18 and 29 instructions respectively, with no loads or stores.

At the largest admitted capture, maximum hit instruction counts are
48458, 50506, 40010 and 41034; maximum block counts are 6217 for 32-bit and
4233 for 64-bit. All fixed shifts are below 64; the only variable head
shift is masked to 0..W-1. These are static bounds pending execution.

The independent reference examines individual bits using byte indexing,
integer division and modulo. It does not parse HIA, assemble a machine
word or use ctz. The 128 literal rows retain complete decimal integer
tokens and expected output bytes. The deterministic case module imports
neither the reference nor the interpreter.

## Planned source qualification

Twenty new source controls cover the complete 12028-case corpus
(2845, 2845, 3169, 3169 by export), 128 literals at offsets 0..7,
all first-byte values at all eight offsets, bit and word boundaries,
32-bit aliases, full-u64 fast returns, tail padding, complete allocations,
source-mode/hash refusal, maximum scan fuel, complement and split-search
properties. Actual HIA mutations comprise 42 scoped semantic witnesses;
32 scoped parser mutations must refuse. Strict observation controls
reject bool/float aliases and empty mapping/string substitutes for lists.

The controls retain six original JSONL stream roles and actual
interpreter counters, including calls that fail before returning. They
snapshot all 41 declared source/data paths before and after the suite;
30 author pins include all 24 Linux source files, the fixed toolchain
profile, complete typed/author/control parents, the literal fixture and
typed whole inverse. The two further author/control inverse fixtures are
declared source inputs. No previous component's tests are repeated or
credited to this candidate.

The complete author, typed interpreter and controls parent transformations
are retained as data. All source tests, HIA compilation, machine execution,
native observer validation and guest boot qualification remain unexecuted.
The lib family and overall Linux acceptance status remain unchanged.
