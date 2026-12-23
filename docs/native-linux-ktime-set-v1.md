# Linux ktime_set in HIA

The export `native_linux_ktime_set_v1(secs:u64,nsecs:u64) -> (u64)` implements fixed Linux `ktime_set` for complete raw 64-bit inputs. It has one function, three blocks, eleven IR instructions, zero effects, imports, buffers or state.

## Linux behavior and proof

The source lock fixes Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, x86-64 LP64 and CONFIG_64BIT. Full ktime/type/word-size headers, the Makefile and Documentation/atomic_t.txt are retained. The Makefile adds `-fno-strict-overflow`; the documentation states that this implies `-fwrapv` and two-complement signed overflow. No later flag override is selected. Unsigned-long to s64 conversion preserves the complete raw word under this ABI.

Let M=2^64, H=2^63, K=H-1, B=1,000,000,000 and S=floor(K/B)=9,223,372,036. Let s be signed seconds and n the raw unsigned nanoseconds word. Linux returns K when s>=S; otherwise its result is (s*B+n) modulo M. Casting n to s64 changes it by zero or M, preserving the residue.

HIA ranks the seconds word x as r=(x+H) modulo M. For x<H, r=x+H=s+H; for x>=H, r=x-H=(x-M)+H=s+H. Thus r<H+S exactly when s<S. The comparison constant is 9,223,372,046,078,147,844. Unsigned wrapping multiply and add produce the same residue as the signed wide-integer model. This establishes the lowering on the complete domain.

Nanoseconds need not be below B. There is no post-addition clamp. The seconds cap is inclusive.

| Signed seconds | Raw nanoseconds | Raw result |
| --- | --- | --- |
| 0 | M-1 | M-1 |
| -1 | B-1 | M-1 |
| -1 | B | 0 |
| -H | n | n |
| -H+1 | 0 | B |
| S-1 | 1,854,775,808 | H |
| S | any word | K |

## Validation structure

Sixteen complete pins and nine component files form the 25-file source cohort. The reference uses arbitrary-precision arithmetic and signed byte decoding without importing the author or interpreter. Cases cover bit boundaries, the inclusive seconds cap, unrestricted nanoseconds, deterministic broad samples and cancellation partners.

Six exact interpreter edits restore the complete add-safe parent `946c2b7b371eeb6470b4ac9e96a7c67602f87718`. They select the new export/parameter names and add wrapping multiplication. The scalar grammar remains acyclic, and paths take at most nine instructions.

Fourteen controls cover source/ABI/lock identity, Linux definitions and flags, whole interpreter inversion, corpus partners, all vectors, eighteen literal goldens, saturation, negative seconds/high-bit nanoseconds, 349,504 exhaustive reduced-word pairs, nine semantic mutants, twelve structural/effect refusals, exact raw types and parameter order.

This source increment supplies the implementation and independent model controls. Ordinary compilation, native object admission, native calls, shared registration and kernel/guest integration have separate execution records.
