# Source contracts at the three selector call sites

This is a direct derivation from the complete fixed HIA module, after reading the three caller functions and the upstream `f32/f30/f14` chain. It records the source conditions needed to interpret the machine ABI windows. It does not establish the callers' earlier machine-value invariants or their atomic and interrupt behavior.

The fixed module is `src/x86_native_stack_bounded_dispatch.hepta`, Git blob `d4de068775008199b30699cd89f756220d5b8f6a`, 85,613 bytes. The complete function identities are retained in [source-contracts.json](source-contracts.json). The actual object is `ee8035b0ebab314f02a2bfa7f262f80721dd24bd`; its three remapped CALL offsets are shown below.

| Caller source block | Text CALL offset | Arguments to f38 | Status at the source call |
| --- | ---: | --- | --- |
| f12.choose | 23659 | cmask, cnum, ccur | Count, cursor and bitmap are in the helper's valid domain |
| f10.preempt | 27047 | bits, realn, pc | Count and cursor are valid; the bitmap may require the helper's invalid-input result |
| f31.choose | 57738 | cb, cn, cd | Valid under the inherited f32/f30/f14 entry contract |

## f12: clean ready bitmap and bounded cursor

The only route from entry to `choose` passes `start.valid`, `decode.room` and `check.both`. The first guard gives `2 <= count <= 32`, `current < count`, and a distinct selected index below count. Decode takes the low 32 bits of `before` as the bitmap and requires its generation to be at most `2^32 - 3`.

In `check`, `idleidx = count - 1` is therefore between 1 and 31. The checked shifts have valid counts. The two conditions in `both` require the current bit to be absent and `bitmap >> idleidx == 0`.

For an unsigned value and a shift count k in [0,63], `x >> k == 0` implies `x < 2^k`. Thus this bitmap is below bit `count - 1`, which also ensures that all bits above the helper's `count` boundary are zero. Along the normal source path, f38 cannot return the invalid-input value 65. It returns 64 for an empty bitmap; otherwise its selected index is below the idle index and differs from the current index.

This argument concerns the source values carried into `choose`. The later cmpxchg compensation and the machine instructions that previously computed these values are separate obligations.

## f10: invalid input is an intentional return path

Entry requires `2 <= count <= 32`, both indices below count, and distinct indices. The path to `preempt` takes the non-idle branch of `topology`, so `current != count - 1`. Together with `current < count`, this gives `current < count - 1`.

The helper receives `realn = count - 1`, which is between 1 and 31, and `bits = before & (2^32 - 1)`. There is no earlier condition clearing bits at or above `realn`. A caller ABI check must therefore allow f38's invalid-input result 65 here.

The subsequent `good` condition requires both `pick == selected` and `selected < realn`. Since realn is at most 31, neither 65 nor the empty result 64 can satisfy that conjunction. Both are routed to `invalid`, which returns 65, before calling f11.

For example, the source inputs count=3, current=0, selected=1 and reason=0 reach `preempt`. A low bitmap of 4 gives helper arguments (4,2,0), whose invalid result 65 fails `good`. Bitmap 0 yields the empty result 64 and also fails it. Bitmap 2 yields index 1 and passes `good`; the subsequent f11 call still requires its own contract. These are algebraic source illustrations, not new native executions.

## f31: the count bound comes from its caller chain

The complete fixed module has one call to f31, from `f32.predict`. That block is entered only after `f30(packed,...)` returns 0.

The only normal zero return of f30 is its `yes` block. Reaching it requires the earlier `start.good` predicate, which includes both `dep < n` and `b8`. Predicate b8 requires f14 to return 1. The only normal return of 1 in f14 follows its `good` predicate, containing `n > 1` and `n <= 32`.

The topology value passed to f14 is the low 16 bits of the high word of the original packed argument. Extracting its low six bits gives exactly the n field used in f31. Likewise, extracting bits [6,11) gives the same departure index; the intermediate 16-bit mask does not alter either field. f32 forwards the original packed value unchanged.

Consequently normal source calls along this chain enter f31 with `2 <= n <= 32` and `dep < n`. Its `idle = n - 1` is between 1 and 31 before the variable shift. The `clean` and `absent` predicates then ensure a bitmap below the idle bit with the departure bit absent. On entry to `choose`, f38 therefore has valid count, cursor and bitmap arguments and cannot return 65.

This is an inherited contract. f31 does not itself check the count lower bound before its variable shift, so this packet does not give it a standalone total contract for arbitrary direct entry.

## Connection to the machine evidence

The helper's fixed machine relation and source identity join establish its conditional behavior once its own entry contract holds. The three call-window checks establish which caller frame cells are copied into its argument vector and where its eight-byte result goes.

Connecting the entire caller requires an additional correspondence between those frame cells and the HIA values derived above. A correct copy from a named frame cell is insufficient by itself to establish the earlier computation of that value. The arrival, source-value and normal control-state premises remain explicit.

Concrete access permissions, physical nonaliasing, lifetime, CET state, asynchronous interruption, CAS linearizability and scheduler liveness also remain open. This source derivation closes no whole-system gate and adds no native or guest execution.
