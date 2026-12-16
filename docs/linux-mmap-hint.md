# Linux mmap address-hint rounding

This inactive scalar component implements the numeric relation of Linux
`round_hint_to_min` for **x86-64 LP64 and 4 KiB pages**. It rounds an address
hint using a fixed `mmap_min_addr` value supplied by its caller. It does not
read global configuration, dereference an address, find an available range,
or create a mapping.

The source uses the existing
[`hepta.hia.program.link-scalar.v1` profile](native-hia-scalar-link.md).
Its qualification at this source checkpoint is exact authored text, structure,
and a symbolic source-level relation. No compiler or subject entry is executed
by the author or static check.

## Pinned original and call position

The Linux reference is
[gregkh/linux 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/commit/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).
The [ABI](../compatibility/linux-mmap-hint-abi.json) records the exact Git blob
identities of all inspected definitions.

| Definition | Fixed source |
| --- | --- |
| Original helper and its branch order | [mm/mmap.c:222-229](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mmap.c#L222-L229) |
| Non-fixed call condition, after MAP_FIXED_NOREPLACE preprocessing | [mm/mmap.c:364-369](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mmap.c#L364-L369) |
| PAGE_ALIGN uses ALIGN and PAGE_SIZE | [include/linux/mm.h:225](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/mm.h#L225) |
| PAGE_SIZE and the 64-bit PAGE_MASK | [include/vdso/page.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/vdso/page.h) |
| Typed unsigned addition and mask in ALIGN | [include/uapi/linux/const.h:48-49](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/const.h#L48-L49) |
| x86 4 KiB selection and its shift | [arch/x86/Kconfig:279](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/Kconfig#L279), [arch/Kconfig:1393-1400](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/Kconfig#L1393-L1400) |

Linux first applies the `MAP_FIXED_NOREPLACE` to `MAP_FIXED` promotion, then
uses this helper only if `MAP_FIXED` is absent. A future caller must preserve
that condition. This component does not receive flags and does not implement
that preprocessing itself.

## Scalar interface and exact arithmetic

```text
native_linux_round_hint_to_min(hint:u64,mmap_min_addr:u64) -> u64 effects()
```

The existing scalar ABI supplies `hint` in `RDI`, the minimum in `RSI`,
and returns a full `u64` in `RAX`. There are no borrowed roots, imports, or
source calls. Expected `HIALNK01` metadata contains exactly one two-parameter
export, a `u64` result, and an empty effect set.

The original C helper has one argument and reads a global minimum. The HIA
component exposes that numeric dependency as a second scalar. Its source
relation is conditional on the fixed minimum value used by the original
helper; it does not establish configuration custody or concurrent update
semantics, and is not declared as a replacement C symbol.

For `M = 2^64`, define:

```text
mask = 0xfffffffffffff000
h    = hint & mask
a    = ((mmap_min_addr + 4095) mod M) & mask
```

The result is `a` exactly when `h != 0` and unsigned `h < mmap_min_addr`.
It is `h` otherwise.

The source preserves the operation order: floor the hint; test the floored
value for zero; compare a nonzero value against the minimum; conditionally
round the minimum upward. The zero path returns before the comparison against
the minimum. Equality preserves the floored hint.

The addition for `a` is wrapping `u64` arithmetic, matching the LP64
`PAGE_ALIGN` expression. The component adds no overflow refusal, saturation,
address-range check, or security decision. All input pairs have a numeric
result; that result is not proof of a valid or available mapping address.

| hint | minimum | Numeric result | Source property |
| --- | --- | --- | --- |
| `0` | `0x10000` | `0` | Empty hint is preserved |
| `0xfff` | `0x10000` | `0` | Flooring precedes the zero test |
| `0x1000` | `0x10000` | `0x10000` | A nonzero low hint selects the minimum |
| `0x12345` | `0x10000` | `0x12000` | A retained hint is floored |
| `0x100ff` | `0x10001` | `0x11000` | An unaligned minimum rounds upward |
| `0x100ff` | `0x10000` | `0x10000` | Equality after flooring does not adjust |
| `UINT64_MAX` | `UINT64_MAX` | `0` | Full-width upward alignment wraps |

These are mathematical examples, not recorded subject calls. In particular,
the final row retains the original arithmetic on the full numeric domain; it
does not admit that minimum as a valid system configuration.

The contract excludes x32/ILP32 and other page sizes. There are no implicit
casts to 32 bits and no signed address comparisons.

## Source-level proof and reproduction

The [static proof record](../compatibility/linux-mmap-hint-static-proof.json)
binds the exact HIA source and ABI bytes. It partitions all input pairs into
three disjoint cases:

1. `h == 0`: the source returns the floored zero immediately.
2. `h != 0` and `h < minimum`: the source computes the same wrapping
   addition and page mask as the original `PAGE_ALIGN`.
3. `h != 0` and `h >= minimum`: the source retains the floored hint,
   including equality.

The typed unsigned operations and constants yield the original numeric
relation in each case. Every source path terminates without calls, loops,
loads, stores, borrowed views, or effects. This is a source-level argument
conditional on HIA integer semantics, not a proof of compiler correctness or
of any emitted native bytes.

The source has one function, four blocks, eight value instructions, and four
terminators: twelve source instructions total. Its longest source path has
eleven instructions. These counts are not machine instructions, stack bounds,
executions, or test calls.

```sh
python3 tools/author_linux_mmap_hint.py --check
```

The author uses only Python's standard library. Without `--check`, it
recreates the HIA, ABI, and proof text. With `--check`, it verifies their
exact bytes and declared source structure. Neither mode invokes a compiler,
evaluates HIA, loads a native library, or runs a subject entry.

## Existing owner boundary

At integration base `02d1a95be64c073e35f6e73255a45d631ce03499`, the original
anonymous mapper's admission still requires address zero, offset zero, and
flags 34. Its first-fit search remains in its existing bounded window. The
shared VM coordinator still imports that owner. This new scalar source is
not connected to either route.

Supporting general non-fixed mmap hints still requires the correct caller
ordering, authoritative minimum configuration, free-area search, address and
length admission, security checks, VMA and accounting ownership, and actual
mapping publication. Fixed mapping behavior remains a separate obligation.
No existing owner, VM source, brk contract, compiler lock, or runtime route is
modified by this component.
