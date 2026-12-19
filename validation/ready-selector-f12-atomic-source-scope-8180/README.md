# f12 atomic boundary and f10 dependency scope

This is a fixed-source algebraic contract and implementation scope. It is not a new machine proof or an authorization to execute the saved objects. The source is the complete d4de0687 module; the three whole-function identities are checked against the preserved c560f0bc source/frame record.

## Exact f12 boundary

After its numeric and topology guards, f12 obtains p = f38(B,n,c), where B is the low 32 bits of before and G is its high 32 bits. The result p remains a u64.

The empty path accepts only p=64, selected=n-1 and current!=n-1, and forwards B unchanged. The claim path accepts only p!=64 and selected=p; it forwards B XOR (1<<p). The existing selected<count<=32 guard makes that last shift safe without assuming a general bound on p.

Both admitted paths converge on exactly one source operation:

- address: slot;
- second argument: ((G+1)<<32) | afterbits;
- third argument: ((G+2)<<32) | B.

The second argument denotes the computed post-state word, not the input before word. This function is attempting a compensation transition. G<=2^32-3 ensures both generation additions and the two high-word constructions fit the specified fields.

The operation's returned u64 Q is kept opaque. If Q equals the second argument, the source executes one mfence and returns 0. Otherwise it returns 66. Every source rejection returns 65 before that atomic operation. The complete seven-way partition and all six checked-shift obligations are in f12-source-contract.json.

No initial memory value is inferred from before. Numeric alignment, nonzero and lower-address tests do not establish a mapped writable region, memory ownership, atomicity or fence ordering. Those are separate contracts and premises.

## Fixed machine work still required

| Function | Complete interval | New interval or missing coverage | Main remaining boundary |
|---|---|---|---|
| f12 | [22013,25073), 505 instructions | [23664,25073), 231 instructions / 1409 bytes | 8-bit alignment TEST, LOCK CMPXCHG, MFENCE and full returns |
| f10 | [25073,27612), 400 instructions | [27052,27612), 91 instructions / 560 bytes | Additional calls to effectful f11 and f12 |
| f11 | [18083,20002), 334 instructions | Complete restricted value/effect relation missing | Its own atomic compensation and success fence |

The preserved f12 byte inventory shows TEST DL,7 at 24861, an alignment UD2 at 24866, the locked operation at 24882 and MFENCE at 24950. The source proves alignment for the forwarded address. A new machine relation must still connect that exact value to RDX before excluding the machine trap. This document does not substitute a source label for that correspondence.

## Why f10 requires both callees

f10 validates topology and mode, then returns f11 or f12 results on the admitted branches. It has no direct atomic operation and no local address validation. Its preempt branch can legitimately receive selector result 65 when the bitmap contains forbidden high bits; the exact-result comparison prevents that value from passing as a selected task.

Full f10 qualification therefore requires explicit f11 and f12 effect contracts. Normal completion, preserved frame/control state and memory isolation cannot be assumed merely because their source signatures agree. The dependency scope records all branches, the saved call targets and conservative transitive stack intervals.

The proposed next work is bounded source/data analysis: decode the missing exact records, prove pre-atomic values and guards, separately establish the primitive/fence contract, then compose complete callees and dispatcher. No old method, compiler, target, guest or stopped path was executed for this scope.
