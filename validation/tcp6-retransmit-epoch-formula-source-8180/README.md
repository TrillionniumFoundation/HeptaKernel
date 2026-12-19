# Exact PIT epoch conversion at the existing TCP retransmission caller

The new staged candidate `src/net_tcp6_retransmit_epoch_formula.hepta.in` replaces the private threshold table used by the existing `rt_main/deadline -> rt_epochs` call. The production parent remains `src/net_tcp6_retransmit.hepta`, blob `2a160dcc870cb3fcc5f96ab127408d31d6c0bc4e`.

This is a source candidate with a complete integer argument. It has not been compiled, interpreted as HIA, loaded, or used to send packets. The existing threshold table was already correct; this change expresses its PIT conversion directly while retaining its entire u64 behavior.

## One complete function changes

The parent contains eighteen complete functions. Seventeen remain byte-for-byte identical, as does the `hepta.hia.program.v8` source header. Only `rt_epochs` is replaced: 938 bytes including its final LF become 1,388 bytes. Its u64 parameter and result remain the same. Its declared effects change explicitly from `effects()` to `effects(trap)`, because the new formula uses `int.div.checked`.

The only source call to that function is the unchanged `v125 = call(v124)` in `rt_main/deadline`. Its caller already declares `effects(read,write,trap)`, as does the unchanged public `tcp6_retransmit` function. All 182 internal call occurrences were checked against the complete eighteen-function declarations; every target exists and its declared effects remain included in its caller.

The public three-view contract remains source-identical: read-only 640-byte TCP owner, output view of at least 586 bytes, and a 160-byte command/timer view. The 32-byte command prefix, timer state, output construction, rollback gate, ticket validation, generation rules and all other function bodies remain unchanged. No new state field or scratch-output view is introduced.

## Full u64 partition, including unsupported RTO values

The first six comparisons and their select dependencies are retained. They compare the original input to the distinct literals 32, 16, 8, 4, 2 and 1. The selected value now denotes seconds:

- Inputs 1, 2, 4, 8, 16 and 32 select that same value.
- Every other u64 input selects 60. This includes 0, non-menu values such as 3 and 61, the valid 60-second case, the high-bit boundary and UINT64_MAX.

The six singleton cases and their complement cover all 2^64 inputs. The complement has 2^64 - 6 members. Raw arbitrary input is never multiplied by the PIT frequency.

For the normalized seconds value s, the new return is:

```
1 + floor((s * 1193182 + 58975) / 58976)
```

| Input class | Normalized seconds | Original and candidate return |
| --- | ---: | ---: |
| 1 | 1 | 22 |
| 2 | 2 | 42 |
| 4 | 4 | 82 |
| 8 | 8 | 163 |
| 16 | 16 | 325 |
| 32 | 32 | 649 |
| Every other u64, including 60 | 60 | 1215 |

The maximum product is 71,590,920; adding the rounding bias gives at most 71,649,895. Both are below 2^64, so the source wrapping operations do not wrap. The denominator is the positive constant 58,976, so the checked division's zero-divisor failure condition cannot occur. Its quotient is at most 1,214 and the last addition is at most 1,215.

The independent integer rows record quotient, remainder and both endpoint inequalities. For every selected s, `(return-2)*58976 < s*1193182 <= (return-1)*58976`. Together with the complete input partition, these rows establish source-level return equivalence over the full u64 domain. They are ordinary BigInt calculations, not an HIA interpreter or target observation.

## Unchanged clock meaning

The [existing PIT clock contract](../../docs/net-pit-clock-native.md) credits only `max(0, difference-1)*58976` cycles between successful epoch reads. The extra epoch excludes a potentially partly elapsed first window. The fixed Linux baseline `gregkh/linux@7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` also defines `PIT_TICK_RATE=1193182ul` in complete `include/linux/timex.h`, blob `7014ccc638fc7bb1abd7397c67ffbfc6b8c6e5f7`; its original retrieval is retained in the PIT time64 source packet.

This candidate does not call the view-based elapsed-timespec API. That API requires a writable result and quota at most 512, whereas this existing scalar contract retains thresholds 649 and 1215. Clock exhaustion can still prevent observing those later deadlines. No new liveness, wall-clock, exact elapsed-time, syscall or general TCP qualification is claimed.

## Source and future qualification boundaries

`source-derivation.json` retains the complete old and new function, the nine exact internal edits, full-module forward/reverse equality, identities of every complete function and the internal effect checks. `integer-proof.json` records the complete partition and seven constant calculations. `source-inputs.json` pins the source, clock contracts, read-only historical oracle/test and existing Make route.

The old native test continues to target the unchanged production source. Its `credit-partly-elapsed-first-window` control searches literal 22 in the old `rt_epochs/start`; a future activation of the formula candidate must deliberately replace that control with an equivalent formula-aware defect. This packet neither skips that assertion nor executes the old test.

The retained source profile does not establish compiler acceptance of the newly introduced division. Future compiler, object metadata, stack, source-to-machine and runtime checks remain separate. The original native campaign's success is not assigned to this new candidate. No old author/test method, compiler, HIA program, device, target or guest was called.
