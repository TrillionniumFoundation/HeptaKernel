# Twelve-object ordinary math stack alternate v5

This independent alternate carries forward all nine v4 candidates,
adds three independent ordinary numerical objects, and retains 80
exact original v15 objects. All 221 external ABI signatures remain
unchanged. Actual 254 typed edges and 551 PLT32 sites resolve to the
new candidate/old source identities. The original full 291-call C
consumer remains identical.

* Signed128 positive range fit: once the high sign bit is known
  clear, both original unsigned128 and signed128 destinations fit.
  For a <=64-bit destination, the high limb must be zero and the
  low limb at most the exact common type maximum. The old negative
  range path, variable type identity, unsupported bool overflow
  and invalid descriptors remain unchanged. This bypasses only
  duplicate unsigned128 outer validation after the original signed
  outer shape and mode guard. The 77649-row original signed128
  transcript, 21901 true original variable rows per profile,
  literal assertions and three actual compiled mutants remain
  identical. The unsigned provider is deliberately no longer a
  required link; missing common type bounds is still refused.
* Signed128 homogeneous min/max: sign-bit XOR still projects the
  two high limbs onto unsigned order. Instead of the second
  unsigned min/max wrapper, the exact canonical unsigned128
  less-than result selects the original unmodified high/low limbs.
  Equality is indifferent because both limbs are equal. The
  min_not_zero checks occur on the original unprojected operands
  only; invalid mode and the original signed128 compile-profile
  distinctions remain. The 13932 original rows, exact C O0/O2/UBSan,
  three compiled semantic mutants and missing provider control pass.
* U32 LCM nonzero: for positive u32 inputs, v2(lcm(a,b)) is
  max(v2(a),v2(b))<32 and the modulo-2^32 original LCM therefore
  cannot vanish. Thus a zero input returns the other operand and
  two nonzero inputs call the already-qualified ordinary LCM
  provider directly. The original wrapped arithmetic, including
  loss of mathematical divisibility, is unchanged. The original
  14145 rows, 13956 nonzero proof rows, 4716 actual true i386
  original rows, missing providers and scoped real mutants pass.

The unchanged planning formula 3*(native+8)+4096 now passes five
additional scalar exports: signed128 castable/overflows each native
3296 (14008 bytes planned), signed128 minmax low/high each native
2464 (11512 planned), and u32 nonzero LCM native 3920 (15880
planned). Math full HOLD decreases from 51 to 46 of 221. The
independent combined original 290-entry guarded host and
conservative decoder must still qualify this exact v5 identity.
No actual privileged kernel stack, interrupts, kernel callsites,
cryptographic use or production replacement is claimed.
