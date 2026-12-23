# Independent time64 source and arithmetic review

Scope: complete HIA e47232fcc904c97aa5c8feffaf68f7e855a2cfc0 (19,589 bytes), author 308dc7eb8c5bf616052245b935233fa17b85b7a3, generated ABI 353a7290db84ca9643426118e49bbe8f3e56b925, four pinned Linux files, the independent Python integer oracle/cases/R2 tests, and root proof 07ffc810d2b46692d845d80860885c1ed52839a3. This review does not execute HIA, a compiler, decoder, gate, subject, tests, or a guest.

No concrete arithmetic or admission-order defect found.

1. The fixed division helper's two callers establish input <= 2^63-1. Each step processes the next bit at shift 62..0. The invariant floor(v/2^k)=q*10^9+r, 0<=r<10^9 is preserved; candidate remainder <=1,999,999,999 and quotient <=9,223,372,036, so its u64 arithmetic does not wrap.
2. For a negative signed raw input, UINT64_MAX-raw is -n-1. This is defined even at INT64_MIN. With q,r from division, sec=-q-1 and nsec=10^9-r-1 give floor normalization and INT64_MIN=(-9223372037,145224192).
3. to_ns uses the pinned Linux coarse +/-9,223,372,036 second thresholds. Its encoded negative threshold is 18446744064486179580. The non-saturated interior lies within signed64; wrapping arithmetic there returns the intended signed bit pattern. Global split/join roundtrip is intentionally not claimed.
4. validate admits only full-u64 modes 0,1,2 before field reads; the raw unsigned tests for sec<2^63 and nsec<10^9 implement the stated nonnegative predicates. Invalid content returns false, separately from invalid shape/mode EINVAL.
5. compare's add-2^63 map is strictly order preserving between signed64 and unsigned64. Equal seconds use the complete nanosecond difference in [-999999999,999999999]. A result of -22 is published data with status zero.
6. add_safe's admitted seconds sum is <=2^64-2; the optional carry makes it <=2^64-1, never wrapping u64. A strict comparison against INT64_MAX preserves (INT64_MAX,0)+(0,1) as (INT64_MAX,1), while an actual second overflow publishes (INT64_MAX,0).
7. Exact shapes precede field reads; content admission precedes publication. The inherited word loops only touch offsets0/8 plus j0..7. Normal errors preserve all roots; this is logical commit ordering under resident/stable/disjoint/exclusive preconditions, not physical fault or concurrent-write atomicity.
8. Source-level call graph is acyclic, with bounded byte loops and exactly63 division steps. The proof's three-function longest source activation chain is consistent with public -> publish -> write. It is not a machine stack-byte proof.

The root proof's complete integer bounds, signed extrema, saturation statement, comparison distinction and no-hardware/default scope agree with the reviewed source. No correction is requested.

The builder draft uses five exact ABI records from the generated ABI: [1,7]/12/3words; [6,7]/14/4words; [6,1]/10/3words; and two [6,6,7]/14/6words records, all result1/contract1/exportkind2/calls0. It declares one object, five exports, zero imports/relocations, and 1,632 bytes of metadata. Empty relocation sections are permitted; nonempty undeclared relocation sections are rejected by the original inspector.

Execution credited by this review: all zero. Prior model and source-control reports remain their own evidence and are not rerun or converted into object qualification.
