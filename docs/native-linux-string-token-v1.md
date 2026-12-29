# Bounded Linux string termination search and token separation

## Status and purpose

This is a **source-only** HIA implementation of two ordinary library operations: `strnchrnul` and `strsep`. The fixed Linux implementation is `gregkh/linux` at commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It uses stable resident byte views, exclusive mutable storage, and relative offsets rather than exposing raw pointers.

The source, strict author, ABI and fixed-source lock are complete. The actual author check passed four complete templates and eleven structural refusal controls. A separate Python interpreter then executed 83 source-level calls against an independent bytes-search/set model. These observations are **not** HIA native execution or original-C differential execution. No compiler, target library, guest or privileged operation was invoked.

At the audited HeptaKernel main commit `66f0b7fcca2ecada6a00c9b4f8a12e1296c064d3`, the complete `src/` and `compatibility/` inventories and API searches had no corresponding HIA exports. Existing `strnchr`, `strchrnul`, `memscan`, spans, copying and substring implementations were excluded from this work. This module does not replace those components.

## Public ABI

Both functions return a complete u64. `HIA_BAD_SHAPE` is `18446744073709551360`, the u64 encoding of -256. The NULL pointer representation is `18446744073709551615`; it is distinct from every valid offset in this ABI.

| Export | Logical parameters | Physical words | Effects |
|---|---|---:|---:|
| `native_linux_strnchrnul_v1` | `root:readbuf, value:u64, count:u64` | 4 | 10: read, trap |
| `native_linux_strsep_v1` | `source:mutbuf, delimiters:readbuf, cursor:mutbuf` | 6 | 14: read, write, trap |

The profile is `hepta.hia.program.disjoint.v1`. Source and delimiter lengths must be at most `INT64_MAX`. Cursor storage is exactly eight bytes. Every admitted view must be resident for its whole declared extent. Readonly bytes remain stable; mutable roots are exclusive. All three `strsep` roots must be physically disjoint, including the cursor state.

The adapter's shape refusal is an additional bounded-view contract. It is not an errno returned by Linux's pointer-based functions. No raw-pointer alias, concurrent access, MMIO or fault recovery behavior is modeled.

### strnchrnul

The selector preserves the complete raw u64 input and compares only its low eight bits. The count remains a complete u64; it is never truncated to 32 bits.

After checking the view length, the implementation returns the first matching-byte or NUL offset encountered before `count`. If all requested bytes are consumed, it returns `count`. A count of zero returns zero without reading the payload. Absence within a finite count returns a position rather than the NULL result used by `strnchr`.

Before each required byte load, the implementation checks that the current index is below both the count and the resident extent. If a required byte is absent, it returns `HIA_BAD_SHAPE`. An early match or NUL does not require an unused suffix to contain another NUL. The complete input is readonly.

### strsep

Cursor storage contains a little-endian source-relative u64 offset. `UINT64_MAX` represents Linux's NULL input pointer.

All three view shapes are checked before any data read. The eight cursor bytes are then decoded. An original NULL cursor returns NULL with no source/delimiter access or writes. Any other cursor must identify the next resident source byte.

The current cursor is the token's start. For each nonzero source byte, delimiter scanning starts from its first byte and stops at the first match or first delimiter NUL. This corresponds to the fixed original chain `strsep → strpbrk → strchr`. Stable bytes permit the HIA implementation to retain the current source byte while scanning its delimiter set.

On a delimiter match, the implementation writes one source NUL, publishes the match offset plus one in the cursor, and returns the original token start. On a source NUL without a delimiter match, it leaves the source unchanged, publishes NULL in the cursor, and still returns the token start. An empty token is a valid result; it is not confused with an already-NULL cursor.

A delimiter NUL at offset zero matches no nonzero source byte, so a nonempty source yields the whole remaining token once its NUL is reached. If the source byte at the cursor is already NUL, delimiter bytes are not needed at all, even when the delimiter view is empty.

No data store occurs before the complete search decision is admitted. Any shape or required-read failure preserves the full source and cursor. Delimiters are always readonly. Bytes outside the one matching source byte remain unchanged, including bytes after an earlier NUL or a newly inserted NUL.

The cursor publication consists of eight byte stores after the optional source store. It is not an atomic publication protocol for concurrent readers. Matching the final resident source byte may publish a one-past offset equal to the source length. A subsequent non-NULL call refuses that first required read without dereferencing one-past.

## Boundary examples

In the table, `NUL` means a stored zero byte and `NULL` means the u64 cursor sentinel.

| Operation and initial state | Result | Mutation |
|---|---|---|
| Search empty view, count 0 | 0 | No payload access |
| Search `ab NUL`, selector `z`, count 1 | 1 | None |
| Search `ab NUL`, selector `z`, count `UINT64_MAX` | 2 | None |
| Search `ab`, selector `z`, count 3 | -256 encoded as u64 | None |
| Separate `NUL`, cursor 0, empty delimiter view | Token offset 0 | Cursor becomes NULL |
| Separate any bytes with original cursor NULL | NULL | No source/delimiter accesses or stores |
| Separate `abc NUL`, delimiters `NUL`, cursor 0 | Token offset 0 | Cursor becomes NULL |
| Separate `a`, delimiters `a`, cursor 0 | Token offset 0 | Source becomes NUL; cursor becomes 1 |
| Separate `ba`, unterminated delimiters `a`, cursor 0 | -256 encoded as u64 | Both mutable roots preserved |
| Separate `a,`, delimiters `, NUL`, cursor 0 | Token offset 0 | One source NUL; cursor becomes 2 |
| Call again with that one-past cursor 2 | -256 encoded as u64 | Both mutable roots preserved |

A source prefix before the current cursor does not participate in that call. Delimiter suffix bytes after its first NUL do not participate. Leading, repeated and trailing delimiters preserve empty tokens.

## Implementation and termination

The module has four functions, 28 blocks, 84 assignment operations, two store sites and 28 terminators: 114 executable statements under the author's counting convention. Two private helpers decode and encode the eight-byte cursor. The source call graph has maximum depth two and no recursion.

Source and delimiter cursors only increase while checked below their extents. Extents are at most `INT64_MAX`, so incrementing an admitted index cannot wrap u64. The cursor byte helpers execute exactly eight iterations and shift by 0, 8, 16, 24, 32, 40, 48 and 56 bits.

The strict author binds the complete correct template and three exact incorrect templates. It also checks local operand types, function-wide definition uniqueness, all edges and calls, effect sets, reachable blocks and fixed view origins across every edge and loop backedge. The view-origin rule is copied unchanged from the reviewed frozen `string-util-v2` author retained in the fixtures. Its typed CFG parser changes only the required maximum call depth from three to two. The donor is explicitly a frozen local reviewed source; it is not described as a new public-main qualification.

The native stack policy remains 65,536 bytes. Machine code, composed stack usage and native admission have not yet been measured for this module.

## Actual source verification

The author command completed with exit 0, complete stdout and empty stderr:

`python3 -I -S -B tools/author_linux_string_token_v1.py --write --report <new-report.json>`

Its eleven refusal controls include shape and count bypasses, wrong cursor size, missing publication store, a genuine mutable-view origin conflict on a loop backedge, duplicate definitions/attributes, an out-of-range constant, wrong store width, undefined return and missing write effect. The origin counterexample must fail at the typed parser with the precise conflicting block/parameter; complete-template rejection alone is insufficient.

The source interpreter command also completed with exit 0, complete stdout and empty stderr:

`python3 -I -S -B tests/linux_string_token_v1_source_eval.py --output <new-output-directory>`

| Actual interpreted category | Calls |
|---|---:|
| Ordinary fully resident boundary cases | 56 |
| Invalid-length metadata models with zero data access | 12 |
| Continuous calls using the same Python root objects | 12 |
| Declared incorrect-source witnesses | 3 |
| Total source-level calls | 83 |

The three continuous groups cover leading/consecutive/trailing empty tokens, a required-read failure followed by one explicit caller repair and recovery, and a one-past cursor after a final-resident-byte match. They retain complete before/after roots and the one caller update.

All 83 records preserve complete input/output bytes and every interpreted byte load/store. The interpreter observed 690 virtual data accesses and at most 385 source steps in one fixture. Logical invalid-length probes are not allocations of those enormous lengths. Python object continuity is not a native-address or guard-page observation.

The independent model uses whole byte-slice searches and delimiter-set membership, rather than copying the HIA nested-loop control flow. Nine separate literal checks constrain key results. Three incorrect source variants demonstrate count inclusion, missing cursor advance and dropping the final token. Each produced its declared different output in the interpreter. No incorrect implementation has yet been compiled or loaded.

The source-only report is `source-eval-r1/report.json` in the task work directory, SHA256 `fee0b9d51dced4e9a45de6da730d4c784166cdc40f5530325e05e5a53a072d50`. Complete source observations are `source-eval-r1/source-observations.jsonl`, 73,266 bytes, SHA256 `9bcb834a830f4b93856b2453f3143549ab2862d1c6713af648eafcb50dc45f2b`.

## Fixed originals and real consumers

Complete originals are retained under `tests/linux_reference/string_token_v1_locked/`, with byte count, SHA256 and Git blob identities in the source lock. Exact function regions are additionally bound to those complete files. No original C text has been modified or compiled in this phase.

- [lib/string.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/string.c): the public functions and their `strpbrk`/`strchr` transitive helpers.
- [include/linux/string.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/string.h): original pointer/count declarations.
- [lib/bitmap-str.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/bitmap-str.c): `bitmap_parse` uses bounded `strnchrnul` to locate a newline.
- [block/partitions/cmdline.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/block/partitions/cmdline.c): partition-definition parsing repeatedly uses `strsep` for colon, comma, semicolon and closing-parenthesis delimiters.

These consumers establish practical relevance. They are retained as read-only source evidence; this module has not been linked into or executed through either consumer.

## Remaining qualification

The next gate is the existing unchanged ordinary HIA native builder, followed by exact original-C differential calls over these boundaries and actual continuous token state. Needed native checks include complete roots and guards, last-readable-byte match/NUL/count boundaries, zero-count and NULL-cursor no-access paths, wrong implementations, loaded text and the original 65,536-byte stack policy.

This source phase does not claim compiler success, C-reference compilation, native correctness, default-kernel adoption or full Linux replacement. Compiler, native, original-C, target-library and guest invocation counts are all zero.
