# Ordinary math alternate v11

Twenty-four replacement objects, 68 exact original object bytes, 221
unchanged ABI entries, 230 typed edges, 530 actual PLT32. Earlier
qualification artifacts and originals are unchanged.

The ordinary explicit integer mask-rounding candidate computes each
original addition/subtraction once, normalizes to the exact C promoted
width, detects signed overflow by sign-bit identities: addition
`(a xor result)&(b xor result)`, subtraction
`(a xor result)&(a xor b)`. The operands and normalized result are
sign-extended for the original signed type and unsigned operations
never set the signed-overflow flag. Cast-before-sub, independent mask
complement promoted width, and original narrowing flags remain exact.
No actual address, pointer, allocator or device operation occurs.
Complete 156672 original rows (154688 arithmetic-defined), original
GCC wrap/strict, old native/new dual native/Python transcript
`a83396471f04e8899caa1b42be1ef39159c29ee5e683d2fa85396acd106ea1d6`,
3840 true i386 wrap and 3772 strict, 1126 documented arithmetic vs
mathematical projection mismatches retained. Five compiled mutants and
three missing-provider controls; original UBSan controls preserved.
Actual native raw 3888 yields conservative 15784 under unchanged gate.

The other candidate is the **exact separately owned #434** round-up
mixed arithmetic alternate, remote commit
0c88ab21dc0a5dc4c6776d447d91549baee883c9, source path
validation/native-linux-round-up-mixed-stack-candidate-20261224/candidate.hepta
blob f4edcdbfa7981160cb99b130fb211d45daa66d76, object
2fbc5bb686e55f778e6fbcaa2ce68ab43b2bbd1b3709d46a4f64cdefc840372f.
Owner original full 100416 rows, 98878 wrap/97801 strict, four original
C profiles, historical transcript ddb743..., 5 compiled mutants/4
missing providers, and actual 16KiB+4KiB guarded 401664 calls pass.
Owner receipts in that same directory: receipt.json blob
900572c0d2bf5e333299b1f98b8f8b12ff9f6a09 and stack-guard.json blob
52f400dc792218e8884992db694d03992f16be73. Source bytes and rebuilt
object match exactly (no new ownership or duplicate accounting).
New combined actual raw flags3744/value2496, conservative15352/11608;
flags previously admitted, only value newly closes conservative gate.

Original full external 221 ABI C replay passes in both link orders.
Independent combined actual 290 C guard/stack evaluation is separate.
No real kernel stack operation or production replacement is claimed.
