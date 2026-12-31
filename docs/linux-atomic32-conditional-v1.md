# Atomic32 conditional helpers v1

This checkpoint supplies six HIA interfaces for the pinned Linux conditional atomic operations. Source checks and finite input generation have passed. This component has not been compiled or executed; it does not yet have native qualification.

| Export | Original Linux helper | Wire arguments | Result |
| --- | --- | --- | --- |
| f0 | raw_atomic_fetch_add_unless | slot, addend, unless_value | Observed old int bits, zero extended |
| f1 | raw_atomic_add_unless | slot, addend, unless_value | 0 or 1 |
| f2 | raw_atomic_inc_not_zero | slot | 0 or 1 |
| f3 | raw_atomic_dec_if_positive | slot | Computed decrement bits, including a rejected negative decrement |
| f4 | raw_atomic_inc_unless_negative | slot | 0 or 1 |
| f5 | raw_atomic_dec_unless_positive | slot | 0 or 1 |

Pointers and scalar parameters occupy u64 wire slots. The counter occupies exactly four live bytes, aligned to four bytes; addresses congruent to four modulo eight are included. Addend and exclusion values are truncated to low32. Integer results carry the uint32_t bit representation zero extended to u64.

The source uses hepta.hia.program.kcas32.v1 and eight cmpxchg32 source sites. The four CAS loops retain the actual observation from a failed CAS and repeat the predicate. The source does not contain cmpxchg64. The initial observation is a non-changing locked CAS, so writable ordinary coherent RAM is required.

## Original functions and signed boundaries

The reference is gregkh/linux revision 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The complete retained atomic-arch-fallback.h and x86 atomic.h are pinned. Nine exact original function bodies are retained: the six helpers plus raw_atomic_read, raw_atomic_cmpxchg and raw_atomic_try_cmpxchg.

Compile-time guards require the original x86 cmpxchg/try_cmpxchg macros and reject any architecture override of the six conditional helpers. The nine original bodies remain byte-for-byte unchanged. The source checker confirms the selected macros against the complete pinned x86 header.

Signed C arithmetic must use -fwrapv. In particular, dec_if_positive first computes the 32-bit decrement and then tests its sign. For INT_MIN, the decrement wraps to INT_MAX and is accepted. Replacing this with a test that rejects every nonpositive original value would change the original behavior. The plan also covers decrement-unless-positive from zero and INT_MIN, increment-unless-negative from INT_MAX, and an allowed zero addend whose bool result is still one.

## Source checks and planned native comparison

From a repository checkout:

```sh
/usr/bin/python3 -I -S -B tools/author_linux_atomic32_conditional_v1.py --check
/usr/bin/python3 -I -S -B tests/linux_atomic32_conditional_v1/check_source.py \
  --output /tmp/heptakernel-atomic32-conditional-source-check
```

The destination must be new. These commands check exact author/source identity, Python syntax, six exports, eight CAS32 source sites, unique SSA names, complete original-header identities, exact retained bodies and macro branch selection. They generate 4,424 sequential input pairs and 16 planned eight-thread trials, with 8,520 planned returned calls per implementation. Every four-byte position in a 4,096-byte page is represented.

The generated data covers equality and inequality after high32 truncation, all listed signed edges, zero addends, wrapping transitions, stop-at-sentinel contention, zero gating, and signed-boundary contention. It is input and expected-value data only. No HIA or original-C function is called by the generator.

The author, plan and source-check entries reject both -O and -OO before generating or writing outputs. The six actual refusal records and all source-check commands are preserved under validation/linux-atomic32-conditional-source-v1/.

Future native qualification must use the original C functions with a four-byte atomic_t, retain complete neighboring pages and guard pages, record only actual returns, preserve missing-terminal counts as unknown, and bind the executed library images. No MMIO, concurrent reclamation, general HIA/LKMM proof, guest integration or production-default change is included. Full Linux acceptance remains HOLD.
