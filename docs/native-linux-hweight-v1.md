# Linux software hweight family, source candidate v1

This independent component implements the four supplied-value software helpers `__sw_hweight8`, `__sw_hweight16`, `__sw_hweight32` and `__sw_hweight64` from Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It is a source candidate. No new compiler, decoder, gate, native load/call, guest execution or CI run is claimed here. The existing `lib` family obligation remains NOT_IMPLEMENTED; the component does not establish a full Linux rewrite.

## Exact interface

| Export | C argument normalization | Counted bits | Result | HIA signature |
| --- | --- | --- | --- | --- |
| `native_linux_hweight8_v1` | low32 of the raw u64 word | low8 | integer 0..8 | u64 -> u64 |
| `native_linux_hweight16_v1` | low32 of the raw u64 word | low16 | integer 0..16 | u64 -> u64 |
| `native_linux_hweight32_v1` | low32 of the raw u64 word | low32 | integer 0..32 | u64 -> u64 |
| `native_linux_hweight64_v1` | complete raw u64 word | all64 | integer 0..64 | u64 -> u64 |

The result is unsigned scalar data, zero extended to the full register word. It is never an errno or a Boolean. Every raw u64 input is admitted. There are no buffers, borrowed views, imports, state, allocations or external calls; buffer alignment has no meaning for this scalar interface.

The existing Disjoint profile is unchanged. Each export uses parameter code1, result code1, one register word and metadata contract1. Four records predict `32 + 320 * 4 = 1312` metadata bytes and zero relocations. These are source expectations, not observations from a new object.

## Linux arithmetic and branches

The complete `lib/hweight.c` is pinned, including both `CONFIG_ARCH_HAS_FAST_MULTIPLIER` branches and the `BITS_PER_LONG == 32` and `64` alternatives. Four complete function texts are separately bound in the source lock. Fourteen full Linux files preserve the software definitions, generic/constant wrappers, selected integer declarations and word-size evidence. The files are a bounded semantic source selection, not a recursive header or Kconfig closure.

The HIA follows the ordinary LP64 non-multiplier algorithm. Subtraction forms independent two-bit population subtotals, masking and addition combine these into four-bit and eight-bit subtotals, then byte folds produce the total. The 8/16 functions discard the unused high subtotal groups; preserving the C low32 argument normalization does not make the upper unused bits contribute. The largest result is64, so its final byte mask is sufficient.

For the fast32 C branch, `w * 0x01010101` must wrap to u32 before shifting24. The full product in an unbounded host integer is a different operation. The fast64 branch wraps to u64 before shifting56. The 32-bit-long form of `__sw_hweight64` adds two independent software32 results. Controls compare all these branch expressions to the per-bit oracle; they do not execute or compile C.

## Checked-shift effect

The pinned compiler effects source requires effect mask8 for `int.shr.checked`. The HIA therefore declares `effects(trap)` even though all canonical shifts are constants in `{1,2,4,8,16,32}` and each is below64. Every canonical input returns; there are no memory effects. This conservative effect annotation reuses the existing compiler contract and does not relax it.

The source has4 functions,4 blocks and100 IR instructions including returns. Each function is straight-line and has globally unique local SSA names. The bounded interpreter accepts at most64 instructions per function and rejects an invalid shift if deliberately introduced by a control.

## Independent source controls

The reference counts individual selected bits in a loop, without using the HIA mask/subtract/add algorithm. The planned deterministic corpus contains79,700 rows, retaining distinct labels even where input words repeat:

| Entry | Planned rows |
| --- | ---: |
| hweight8 | 3,733 |
| hweight16 | 69,013 |
| hweight32 | 3,477 |
| hweight64 | 3,477 |

The corpus includes every low8 and low16 value, full-width single-bit/complement cases, byte-position tables, boundaries and deterministic raw-u64 words. Ninety-six independent literal facts cover all four entries. Source controls also check complement/rotation/split properties, single-bit direction, the nonmonotonic pair127/128, full64 high-bit distinctions and exact integer carrier types. A strict type check distinguishes Boolean `False` from integer0.

Twenty-four function-scoped HIA mutations each have a concrete differing result witness. Eighteen parser mutations are expected to be refused. Four explicit fuel refusals and one deliberate shift64 refusal retain the original interpreter call/return difference; observations are never repaired to force those totals equal.

The three-function text interpreter derives from the complete published ktime-scalar interpreter through10 explicit full-text edits, with exact forward and inverse reconstruction. The author derives from the complete scalar author through10 explicit edits; five complete helper functions remain byte-identical. The complete old files are inert `.txt` data and are never imported or executed. The corpus/reference/controls are new component-specific sources.

The planned cohort is32 immutable inputs:23 data pins and9 new component sources, with5 project modules. Its full before/after inventory includes documentation; that inventory is not presented as a pure functional import closure. Sixteen controls will retain five original JSONL observation streams and the original interpreter counters. All quantities in this paragraph remain planned until the exact source request is reviewed and root runs it once.

## Execution boundary

Only root may start the separate reviewed PREP and SOURCE phases. PREP will copy the exact Git text bundle into a fresh private root, check full bytes/modes and bounded AST/source structure, and preserve all original inputs. SOURCE will use `python3 -I -S -B` under the inherited audit barrier, reject process/compiler/native operations, run the sixteen original methods, and retain all complete streams and observations. The output must be fresh, absolute, canonical and outside the source root.

No shared native registry, Makefile, workflow, compiler, linker, loader or gate file is changed by this candidate.
