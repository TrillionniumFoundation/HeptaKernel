# Ordinary math buffer alternate v20buffer

46 alternative objects + 46 byte-exact original objects, unchanged 221
external ABI. All 199 scalar and 17/22 caller-owned numerical packet
entries pass the original conservative bound 3*(raw+8)+4096<=16384.
Five remaining packet entries HOLD: intlog, abs/frac and three polynomial
entries. Original sources, historical proofs and original HOLDs remain intact.

Math64 numerical round packet raw 4080->16360. Original GCC O0/O2/UBSan
strict and kernel signed plus generic/x86 wide profiles; 377093 original
defined values across nine modes and explicit original UB/refusal boundaries.
Original wrap versus mathematical ceil/closest distinction preserved.
Original C/new/old/model transcript d695b7590f80c910765b3dd37d48142e393a41f6f0ce82361a6b7a6b625d25eb.
The first deliberately bad width mutation trapped when narrowed divisor
was zero; retained first-mutant-trial.txt, then use a valid wide input
that detects wrong no-write rather than a trap. Six compiled mutants pass
the corrected witness suite, original eight UB/wrap controls and missing
or wrong typed provider checks. New standalone wide arithmetic scalar
also reruns the full historical 76014 each unsigned wide generic/linked
rows and six compiled mutants, exact original transcript
65a5545aaacf715db9b5a5f065c3c6719eccd4b8332361739c0ed91a4d68bdb1.
No replacement of the canonical high/low product provider.

Aggregate both shared numerical alternatives from #434 without copying
or counting their original evidence twice:
- mixed overflow commit 85a94dc1293881753bf9d2c0f47ea78b1e4d6590,
  source blob 9232def34a1f37686e6779e6b340f9999b4c4ddd,
  actual object e8c12dd76e99a85963045a76c059abef33dbafbc70815b87a637b087fe28d042;
  owner original 847360 inputs/three C profiles/new+old native, 280 refusals,
  six mutants, actual guarded 847423 rows each dual order.
  Owner receipt blob 664c9a85b9df1d34a90f636edcf38e28a18bbfae,
  guard blob 56ad862f9cf3ad2e2a4e1aa17e0d77a22578d566.
- finite integer CORDIC coordinate math commit
  729c2571bf1db98930e826102dbf82262274004a, exact source blob
  5bf9a82a4ef51c9d00491f4de7107e7855bc668f, actual object
  bad95779b6d3b99eb7934b8f23942456ecfd44be70c5fad487cb8588bb2e51fb;
  owner original 115546 wrap/32589 strict value comparison, four
  original UBSan negative controls, original 18 Decimal constants, eight
  actual mutants, 276 refusals, guarded 115609 rows in each order.
  Owner receipt blob 98fe57059f58bf471347f064a2d8af7035f18733,
  guard blob 1777c6fe9c7d6a9e7e22436ac66f3d7caf296bb5.
  This is a newly fused *private* ordinary numerical adapter, one old
  import removed, original scalar objects retain unchanged identity.
Both actual aggregate bounds raw4064->16312. The exact narrow register
forms movswq %ax,%rax (48 0f bf c0) and cmovne %rcx,%rax (48 0f 45 c1)
are the only new allowed decoder forms. Existing SP/memory/branch and
frame recurrence checks are unchanged. Initial unknown mnemonic reject
retained in decoder-trial.txt.

Actual user-space C guard for math64 382987 rows per order (forward,
reverse, and unchanged original), wide generic+linked 152095 rows per
order each: 2061531 positive calls, zero discrepancies; wrong expectation
one each. Pthread stack 16KiB + verified 4KiB live caller reserve and
both isolated mapping guard pages. All existing 221 ABI C fixture imports
pass. Ordinary supplied math only; no actual kernel stack, address,
buffer, state, sensor, control, hardware or production qualification.
