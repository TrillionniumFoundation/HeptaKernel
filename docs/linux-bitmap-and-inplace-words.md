# In-place Linux bitmap AND and ANDNOT

Two HIA exports implement the in-place specialization of Linux
`__bitmap_and` and `__bitmap_andnot` at commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The target is explicitly
**x86-64, little-endian, LP64**, with 64-bit unsigned long and 32-bit unsigned int.
The first operand is the exclusively owned mutable destination; the second is
a disjoint immutable source view.

Both exports have the borrowed ABI `(mutbuf, readbuf, u32) -> u32`, five
physical machine words, and read/write/trap effects. This is a HIA component
ABI. It is not the raw Linux pointer/bool calling convention.

## Result and exact extent

| Return | Meaning |
| --- | --- |
| 0 | Successful result has no set valid bit, including a zero count |
| 1 | Successful result has a set valid bit |
| 2 | A nonzero request has a short destination or source view |

For a nonzero request, both lengths must cover `8 * ceil(nbits / 64)` bytes
before the first data read or write. Rejection preserves all destination and
source bytes. Zero returns before even a view-length instruction, readloan, or
extent computation.

The u32 count is widened to u64 before adding 63. The maximum numerator is
4,294,967,358, the maximum word count is 67,108,864, and the maximum extent is
536,870,912 bytes. The source arithmetic safely admits every u32 count. A
successful allocation of that maximum extent has not been tested.

Each complete valid byte receives AND or destination-AND-complement-of-source.
The partial byte is masked, and all other bytes within the rounded last word
become zero. These little-endian byte masks form exactly Linux
`BITMAP_LAST_WORD_MASK(nbits)`. If nbits is a multiple of 64, every byte in the
last word is valid; there is no extra word or accidental zero mask on that word.
Only the masked values enter the nonempty accumulator.

Capacity after the rounded extent is untouched. The entire source is unchanged.
Every destination readloan ends before the corresponding store. The caller must
provide disjoint complete declared views, correct backing, exclusive mutable
ownership and stable source bytes. The implementation does not add a runtime
alias check. Concurrent/per-store trace equivalence is outside this component
contract.

## Original Linux references and independent oracle

The C reference header retains both complete generic bodies and both public
wrapper bodies. Changes are limited to function/callee names and storage/inline
qualifiers. The exact last-word-mask macro and `small_const_nbits` definition
are retained. The latter requires a known count in 1..64, so a literal zero
also takes the generic no-access path.

The independent C oracle uses per-bit boolean truth values and explicitly
zeros bits outside the valid count. A second oracle uses the original Linux
generic and public bodies on distinct aligned unsigned-long arrays. Those
arrays are populated by typed unsigned-long stores from declared unsigned-long
temporaries; the original Linux bodies themselves are unchanged.

The planned native fixture has 142 bit counts, both operations, all nine
source/destination placement combinations, four capacity shapes and three
source patterns. Ordinary source pages are read-only during the HIA call, and
complete source/destination accessible bodies are compared. All 65,536 byte
pairs are checked for both operations. Another 254 dirty-padding-only calls
separately require return false, explicitly verify zero padding bits, and
compare complete arrays.

The finite plan is **162,034 HIA calls**: 146,770 legal successes, 15,228
legal short-view refusals, and 36 separately labelled raw-FFI no-access probes.
It performs 293,108 logical original-C reference checks, four constant-zero C
checks, and 32,494,592 independent bit calculations. These are planned counts,
not observed native results.

The UINT32_MAX and other large-count probes deliberately use absent backing
and short declared lengths. They test early refusal/no-access control flow;
they are **not legal successful borrowed views** or evidence of large backing
allocation.

## Current evidence

The HIA source and methods are frozen. Pure JavaScript integer checks completed
1,179,648 byte truth/mask cases and 320 quotient/residue word-mask cases.
These checks evaluate authored arithmetic equations and fixture counts; they
do not execute or interpret HIA.

No new HIA compile, GCC build, native entry or guest entry has run. The local
execution environment went offline before the approved-method review completed.
The frozen double-compile method differs from the published OR/XOR method only
in the source path, source Git pin and component names. Actual execution remains
a separate reviewed action.

The first local authoring copy of the C harness predates two additional source
assertions/setup refinements. The authoritative final harness is the Git blob
7d36af9ddded8c01734eaa93e588a2fd46a12f9f; it must be materialized before any future
native build. The HIA source used by the compile request has never changed.

Kernel adoption, whole-kernel stack, synchronization, IRQ, SMP and guest
qualification remain open. The source contract is
[linux-bitmap-and-inplace-words-abi.json](../compatibility/linux-bitmap-and-inplace-words-abi.json).
