# Ordinary small-domain polynomial alternative: qualified, not preferred

The exact frozen v23 remains preferred. This alternative changes only
its two 64-bit ordinary polynomial objects. r1..r5 actual conservative
stack raw4096=>16408 all HOLD; r6 uses the equivalent De Morgan
division-valid predicate and reaches raw4080=>16360 (24-byte slack,
less than v23's 312-byte slack). All 221 actual ABI and unchanged
conservative host gates pass. This is a separate opt-in candidate.

Fast proof only in the private addition-domain predicate: if a and x
are each in signed32 range [-2^31,2^31-1] and first division is valid,
q=trunc(a/d) and r=a-q*d have magnitudes <=2^31. Both q*x and r*x
have magnitude <=2^62 and are representable in signed64, and second
division cannot overflow. q*x and trunc(r*x/d) have equal sign when
nonzero; their sum magnitude <= |a*x|/|d| <=2^62. Thus original
strict addition/division domain is defined in that subdomain.
Signed32 detection uses modular bias +2^31 then bitwise union <=2^32-1,
equivalent to both signed32 fits; no exclusion of larger values, which
follow the full original strict predicate. The original multiplication
predicate still runs for every nonzero-degree term. Invalid original
first divisor is rejected before the shortcut; no error path writes.

Full original 97925 defined and 5689 undefined arithmetic rows,
ten native arms, original three C profiles and ten original UBSan
negative controls; same original transcript, all 85 malformed cases,
plus 2178 signed32 transition/large-edge rows (1379 defined,799 undefined)
and fifteen actual compiled mutants. Actual 105877 rows each standalone
and linked across both new link orders and original =635262 positive
host guard calls, no discrepancies; wrong expectation one each.
Same original16KiB user-space stack +4KiB reserve, both guard pages.

Twenty position-balanced timing rounds of exact original corpus compare
v23 and this candidate in same process. All 18,088,420 timed calls
correct. Full standalone time ratio0.9851, linked1.0346; defined-only
standalone0.9940, linked0.9320. This mixed, small result under nonisolated
host concurrency does not robustly compensate smaller stack slack and
one regressing full-corpus entry. Keep v23 preferred, retain r6 and
failed candidate evidence without presenting this as a speedup.
No actual kernel scope or production replacement.
