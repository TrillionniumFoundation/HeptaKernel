# Native HIA jiffies64 comparison qualification

The five exports in `src/linux_jiffies64_v1.hepta` now have an ordinary native
build and a complete 7,488-call campaign. They implement the supplied-counter
comparisons in the pinned Linux `include/linux/jiffies.h` macros. The original
HIA source, ABI, upstream headers and compiler locks are unchanged.

## Results and identities

| Observation | Retained result |
| --- | --- |
| Public exports | Five, with two or three `u64` parameters and a `bool` result |
| Native calls | 7,488: 784 for each of the four pair comparisons and 4,352 range comparisons |
| Distinct named cases | 7,488; 7,456 distinct export/argument tuples |
| Complete result words | 2,605 equal to one and 4,883 equal to zero |
| Subject compilations | Two identical 3,752-byte objects |
| Object SHA-256 | `e12d28df5ff17bbb3a67c1d1e04e157c6dd33ffa6f028f83b454317b231318a4` |
| Shared object | 15,048 bytes; SHA-256 `fddf0391b1d9cad0983b0eb5d8d2c30d2ff6bbf9bf422aebfc442b8978d52455` |
| Original Core admission | One object, five ABI records, zero imports and zero relocations |
| Frozen project inputs | 84, including all three complete locked jiffies/type headers |
| Standalone stack requirement | Maximum 6,736 bytes under the unchanged 65,536-byte policy |
| Saved replay | All 7,488 records rechecked; zero new compilers, decoders, loads or subject calls |

Each scalar-only case executes once. The 32 named repetitions already present
in the original corpus remain explicit observations; they are not described as
additional unique argument tuples. There are no buffer roots in this ABI.

## Complete boolean return binding

The common native runner now admits the declared result codes `u64=1` and
`bool=5`, verifies their exact source signature and binds the original object
metadata. Boolean exports must declare exactly the integer values `[0, 1]`.
The independent model must produce an integer zero or one before execution.

The native observation continues to read the complete 64-bit result register.
It does not narrow the return to one byte or use Python truth coercion. Thus
values such as `2`, `3`, `1 | (1 << 32)` and `1 | (1 << 63)` are rejected even
when their truth value would appear correct. Ten dedicated observer controls
exercise this boundary, source/ABI mismatch, argument binding, duplicate case
identity, header drift and noncanonical model results.

The source lock accepts the existing dictionary representation used by the
time components and the jiffies list representation. Every selected original
header is checked against its locked byte count and SHA-256 before joining the
frozen input set. The existing 13 loader, 17 observer and 25 replay controls
also pass with this change.

## Linux wrap behavior

The full-width corpus retains exact-half-period comparisons. At separation
`2^63`, both strict comparisons are true and both inclusive comparisons are
false. The range predicate preserves the conjunction of the original macros;
arbitrary long ranges are not replaced by a simple unsigned interval test.
The [source contract](native-linux-jiffies64-v1.md) gives the ring identities
and chronological preconditions.

The independent [original-C reference](native-linux-jiffies64-native-reference.md)
executes the extracted, pinned macros separately. Its calls and the source
interpreter observations are recorded separately from these 7,488 HIA calls.
The original 12 model tests and ten source controls pass, retaining eleven
concrete wrong-source counterexamples.

## Reproduction

Run from the checkout with a fresh absolute work directory outside it:

```sh
make -f tools/linux_time64_native.mk test-linux-time64-jiffies-source \
  TIME64_NATIVE_WORK=/absolute/fresh/jiffies-work
make -f tools/linux_time64_native.mk restore-linux-time64-native-tools \
  TIME64_NATIVE_WORK=/absolute/fresh/jiffies-work
make -f tools/linux_time64_native.mk build-linux-time64-native \
  TIME64_NATIVE_COMPONENT=jiffies TIME64_NATIVE_WORK=/absolute/fresh/jiffies-work
make -f tools/linux_time64_native.mk run-linux-time64-native \
  TIME64_NATIVE_COMPONENT=jiffies TIME64_NATIVE_WORK=/absolute/fresh/jiffies-work
make -f tools/linux_time64_native.mk verify-linux-time64-native \
  TIME64_NATIVE_COMPONENT=jiffies TIME64_NATIVE_WORK=/absolute/fresh/jiffies-work
```

The existing native time workflow includes jiffies as its sixth component.
The committed [evidence capsule](../validation/linux-jiffies64-native-20261223/README.md)
retains exact original commands, sources, native records, independent reference
observations and the isolated candidate identity. A hosted job receives PASS
credit only when its actual conclusion succeeds.

## Integration boundary

This result qualifies supplied-value comparisons through the ordinary HIA ABI.
Acquiring live jiffies, HZ conversion, timer queues and delivery, concurrent
timekeeping, clock syscall routing and the complete kernel image remain open.
Default-runtime integration and full Linux acceptance remain false/HOLD.
