# In-place Linux bitmap OR and XOR

Two HIA exports implement the in-place specialization of the generic Linux
`__bitmap_or` and `__bitmap_xor` bodies at commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
The destination is the first operand; the second operand is a disjoint borrowed
read view. Both return u32 status 0 on success or 2 for a short nonempty view.

## Exact memory behavior

Each operation updates `8 * ceil(nbits / 64)` bytes. This preserves the generic
Linux word-rounded behavior, including unused bits in the final word. It does
not normalize a packed tail. Capacity beyond this extent is untouched, and the
entire source remains unchanged. A zero count returns before either view length
or backing memory is accessed. Both nonempty lengths are checked before the
first load, so refusal preserves the whole destination.

All u32 counts are admitted by the arithmetic: widening precedes the addition
of 63, giving a maximum extent of 536,870,912 bytes. The native campaign tests
successful counts through 65,537 bits and inaccessible short-view cases through
UINT32_MAX; it does not claim a successful 512 MiB allocation test.

The mutable destination must be exclusively owned and disjoint from the source.
An internal read loan for the destination byte ends before the write. The public
borrowed-view ABI has five physical machine words: destination pointer and
length, source pointer and length, then u32 count. It is a HIA component ABI;
raw Linux C calling conventions and overlapping loans are separate obligations.

## Original execution

The unchanged qualified HIA compiler was called exactly twice. Both calls exited
0 with empty stderr and produced the same 5,096-byte object
`024f140030d1f9beffe8592934bfd432a399d7fb`.
The object has two exports, no imports or external calls, 672 metadata bytes,
and 3,596 complete text bytes. Both entries have the exact
`(mutbuf, readbuf, u32) -> u32` signature and read/write/trap effects.

One host GCC build and one native executable invocation then passed:

| Observation | Count |
| --- | ---: |
| Native calls | 161,770 |
| Successful calls | 146,522 |
| Short-view refusals with no writes | 15,248 |
| Calls compared with the pinned Linux bodies | 146,300 |
| Independently evaluated bit results | 32,470,016 |
| Whole source/destination bytes compared | 278,659,072 |

The matrix covers 142 bit counts, three patterns, all nine source/destination
placement combinations and four capacity shapes. The source pages are made
read-only during these calls. A separate exhaustive matrix covers all 65,536
input-byte pairs for both operations, with nonaligned views and dirty tail bits.
Twenty-six inaccessible-boundary calls check empty requests and both short-view
positions through the maximum u32 count. These invalid-backing probes are
explicit low-level FFI refusal checks, not examples of valid successful loans.

The oracle computes each bit using boolean truth values. A second oracle uses
the complete original Linux function bodies with only their names/storage
changed; `BITS_PER_BYTE`, `BITS_PER_TYPE`, `__KERNEL_DIV_ROUND_UP` and
`BITS_TO_LONGS` are copied exactly from the pinned headers. LP64 and eight-bit
bytes are asserted by the host fixture.

The native supervisor retained complete stdout/stderr and closed its owned
children without extra signals or reaps. Its executable/tool identities and
selected helpers are fixed; this does not establish a hermetic host libc/SDK.
The original output streams, exact requests, methods and original-reference
relations are retained under
`validation/linux-bitmap-logic-inplace-words-native-8180`.

No guest was entered. Kernel adoption, synchronization, full Linux API coverage
and whole-system acceptance remain open. The machine-readable component contract
is [linux-bitmap-logic-inplace-words-abi.json](../compatibility/linux-bitmap-logic-inplace-words-abi.json).
