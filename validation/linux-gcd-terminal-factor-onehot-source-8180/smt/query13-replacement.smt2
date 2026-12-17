
; SOURCE_ONLY: exhaustive decomposition of original terminal_factor_divides.
; Original query13 is retained separately, not reported as directly evaluated here.
; All 64 factor cases are required; a and every other original word stay 64-bit.
(echo "gcd:terminal_factor_divides:onehot_cover_64:expect_unsat")
(push 1)
(assert (not (= (pow2 factor)
  (or
    (= factor #x0000000000000001)
    (= factor #x0000000000000002)
    (= factor #x0000000000000004)
    (= factor #x0000000000000008)
    (= factor #x0000000000000010)
    (= factor #x0000000000000020)
    (= factor #x0000000000000040)
    (= factor #x0000000000000080)
    (= factor #x0000000000000100)
    (= factor #x0000000000000200)
    (= factor #x0000000000000400)
    (= factor #x0000000000000800)
    (= factor #x0000000000001000)
    (= factor #x0000000000002000)
    (= factor #x0000000000004000)
    (= factor #x0000000000008000)
    (= factor #x0000000000010000)
    (= factor #x0000000000020000)
    (= factor #x0000000000040000)
    (= factor #x0000000000080000)
    (= factor #x0000000000100000)
    (= factor #x0000000000200000)
    (= factor #x0000000000400000)
    (= factor #x0000000000800000)
    (= factor #x0000000001000000)
    (= factor #x0000000002000000)
    (= factor #x0000000004000000)
    (= factor #x0000000008000000)
    (= factor #x0000000010000000)
    (= factor #x0000000020000000)
    (= factor #x0000000040000000)
    (= factor #x0000000080000000)
    (= factor #x0000000100000000)
    (= factor #x0000000200000000)
    (= factor #x0000000400000000)
    (= factor #x0000000800000000)
    (= factor #x0000001000000000)
    (= factor #x0000002000000000)
    (= factor #x0000004000000000)
    (= factor #x0000008000000000)
    (= factor #x0000010000000000)
    (= factor #x0000020000000000)
    (= factor #x0000040000000000)
    (= factor #x0000080000000000)
    (= factor #x0000100000000000)
    (= factor #x0000200000000000)
    (= factor #x0000400000000000)
    (= factor #x0000800000000000)
    (= factor #x0001000000000000)
    (= factor #x0002000000000000)
    (= factor #x0004000000000000)
    (= factor #x0008000000000000)
    (= factor #x0010000000000000)
    (= factor #x0020000000000000)
    (= factor #x0040000000000000)
    (= factor #x0080000000000000)
    (= factor #x0100000000000000)
    (= factor #x0200000000000000)
    (= factor #x0400000000000000)
    (= factor #x0800000000000000)
    (= factor #x1000000000000000)
    (= factor #x2000000000000000)
    (= factor #x4000000000000000)
    (= factor #x8000000000000000)
  ))))
(check-sat)
(pop 1)

; Case k=0; factor=#x0000000000000001; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_00:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000000001) (distinct a z) (aligned a #x0000000000000001)
  (not (and (bvule #x0000000000000001 a) (= (bvurem a #x0000000000000001) z)))))
(check-sat)
(pop 1)

; Case k=1; factor=#x0000000000000002; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_01:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000000002) (distinct a z) (aligned a #x0000000000000002)
  (not (and (bvule #x0000000000000002 a) (= (bvurem a #x0000000000000002) z)))))
(check-sat)
(pop 1)

; Case k=2; factor=#x0000000000000004; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_02:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000000004) (distinct a z) (aligned a #x0000000000000004)
  (not (and (bvule #x0000000000000004 a) (= (bvurem a #x0000000000000004) z)))))
(check-sat)
(pop 1)

; Case k=3; factor=#x0000000000000008; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_03:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000000008) (distinct a z) (aligned a #x0000000000000008)
  (not (and (bvule #x0000000000000008 a) (= (bvurem a #x0000000000000008) z)))))
(check-sat)
(pop 1)

; Case k=4; factor=#x0000000000000010; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_04:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000000010) (distinct a z) (aligned a #x0000000000000010)
  (not (and (bvule #x0000000000000010 a) (= (bvurem a #x0000000000000010) z)))))
(check-sat)
(pop 1)

; Case k=5; factor=#x0000000000000020; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_05:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000000020) (distinct a z) (aligned a #x0000000000000020)
  (not (and (bvule #x0000000000000020 a) (= (bvurem a #x0000000000000020) z)))))
(check-sat)
(pop 1)

; Case k=6; factor=#x0000000000000040; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_06:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000000040) (distinct a z) (aligned a #x0000000000000040)
  (not (and (bvule #x0000000000000040 a) (= (bvurem a #x0000000000000040) z)))))
(check-sat)
(pop 1)

; Case k=7; factor=#x0000000000000080; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_07:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000000080) (distinct a z) (aligned a #x0000000000000080)
  (not (and (bvule #x0000000000000080 a) (= (bvurem a #x0000000000000080) z)))))
(check-sat)
(pop 1)

; Case k=8; factor=#x0000000000000100; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_08:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000000100) (distinct a z) (aligned a #x0000000000000100)
  (not (and (bvule #x0000000000000100 a) (= (bvurem a #x0000000000000100) z)))))
(check-sat)
(pop 1)

; Case k=9; factor=#x0000000000000200; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_09:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000000200) (distinct a z) (aligned a #x0000000000000200)
  (not (and (bvule #x0000000000000200 a) (= (bvurem a #x0000000000000200) z)))))
(check-sat)
(pop 1)

; Case k=10; factor=#x0000000000000400; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_10:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000000400) (distinct a z) (aligned a #x0000000000000400)
  (not (and (bvule #x0000000000000400 a) (= (bvurem a #x0000000000000400) z)))))
(check-sat)
(pop 1)

; Case k=11; factor=#x0000000000000800; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_11:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000000800) (distinct a z) (aligned a #x0000000000000800)
  (not (and (bvule #x0000000000000800 a) (= (bvurem a #x0000000000000800) z)))))
(check-sat)
(pop 1)

; Case k=12; factor=#x0000000000001000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_12:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000001000) (distinct a z) (aligned a #x0000000000001000)
  (not (and (bvule #x0000000000001000 a) (= (bvurem a #x0000000000001000) z)))))
(check-sat)
(pop 1)

; Case k=13; factor=#x0000000000002000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_13:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000002000) (distinct a z) (aligned a #x0000000000002000)
  (not (and (bvule #x0000000000002000 a) (= (bvurem a #x0000000000002000) z)))))
(check-sat)
(pop 1)

; Case k=14; factor=#x0000000000004000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_14:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000004000) (distinct a z) (aligned a #x0000000000004000)
  (not (and (bvule #x0000000000004000 a) (= (bvurem a #x0000000000004000) z)))))
(check-sat)
(pop 1)

; Case k=15; factor=#x0000000000008000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_15:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000008000) (distinct a z) (aligned a #x0000000000008000)
  (not (and (bvule #x0000000000008000 a) (= (bvurem a #x0000000000008000) z)))))
(check-sat)
(pop 1)

; Case k=16; factor=#x0000000000010000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_16:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000010000) (distinct a z) (aligned a #x0000000000010000)
  (not (and (bvule #x0000000000010000 a) (= (bvurem a #x0000000000010000) z)))))
(check-sat)
(pop 1)

; Case k=17; factor=#x0000000000020000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_17:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000020000) (distinct a z) (aligned a #x0000000000020000)
  (not (and (bvule #x0000000000020000 a) (= (bvurem a #x0000000000020000) z)))))
(check-sat)
(pop 1)

; Case k=18; factor=#x0000000000040000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_18:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000040000) (distinct a z) (aligned a #x0000000000040000)
  (not (and (bvule #x0000000000040000 a) (= (bvurem a #x0000000000040000) z)))))
(check-sat)
(pop 1)

; Case k=19; factor=#x0000000000080000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_19:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000080000) (distinct a z) (aligned a #x0000000000080000)
  (not (and (bvule #x0000000000080000 a) (= (bvurem a #x0000000000080000) z)))))
(check-sat)
(pop 1)

; Case k=20; factor=#x0000000000100000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_20:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000100000) (distinct a z) (aligned a #x0000000000100000)
  (not (and (bvule #x0000000000100000 a) (= (bvurem a #x0000000000100000) z)))))
(check-sat)
(pop 1)

; Case k=21; factor=#x0000000000200000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_21:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000200000) (distinct a z) (aligned a #x0000000000200000)
  (not (and (bvule #x0000000000200000 a) (= (bvurem a #x0000000000200000) z)))))
(check-sat)
(pop 1)

; Case k=22; factor=#x0000000000400000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_22:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000400000) (distinct a z) (aligned a #x0000000000400000)
  (not (and (bvule #x0000000000400000 a) (= (bvurem a #x0000000000400000) z)))))
(check-sat)
(pop 1)

; Case k=23; factor=#x0000000000800000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_23:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000000800000) (distinct a z) (aligned a #x0000000000800000)
  (not (and (bvule #x0000000000800000 a) (= (bvurem a #x0000000000800000) z)))))
(check-sat)
(pop 1)

; Case k=24; factor=#x0000000001000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_24:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000001000000) (distinct a z) (aligned a #x0000000001000000)
  (not (and (bvule #x0000000001000000 a) (= (bvurem a #x0000000001000000) z)))))
(check-sat)
(pop 1)

; Case k=25; factor=#x0000000002000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_25:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000002000000) (distinct a z) (aligned a #x0000000002000000)
  (not (and (bvule #x0000000002000000 a) (= (bvurem a #x0000000002000000) z)))))
(check-sat)
(pop 1)

; Case k=26; factor=#x0000000004000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_26:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000004000000) (distinct a z) (aligned a #x0000000004000000)
  (not (and (bvule #x0000000004000000 a) (= (bvurem a #x0000000004000000) z)))))
(check-sat)
(pop 1)

; Case k=27; factor=#x0000000008000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_27:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000008000000) (distinct a z) (aligned a #x0000000008000000)
  (not (and (bvule #x0000000008000000 a) (= (bvurem a #x0000000008000000) z)))))
(check-sat)
(pop 1)

; Case k=28; factor=#x0000000010000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_28:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000010000000) (distinct a z) (aligned a #x0000000010000000)
  (not (and (bvule #x0000000010000000 a) (= (bvurem a #x0000000010000000) z)))))
(check-sat)
(pop 1)

; Case k=29; factor=#x0000000020000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_29:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000020000000) (distinct a z) (aligned a #x0000000020000000)
  (not (and (bvule #x0000000020000000 a) (= (bvurem a #x0000000020000000) z)))))
(check-sat)
(pop 1)

; Case k=30; factor=#x0000000040000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_30:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000040000000) (distinct a z) (aligned a #x0000000040000000)
  (not (and (bvule #x0000000040000000 a) (= (bvurem a #x0000000040000000) z)))))
(check-sat)
(pop 1)

; Case k=31; factor=#x0000000080000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_31:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000080000000) (distinct a z) (aligned a #x0000000080000000)
  (not (and (bvule #x0000000080000000 a) (= (bvurem a #x0000000080000000) z)))))
(check-sat)
(pop 1)

; Case k=32; factor=#x0000000100000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_32:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000100000000) (distinct a z) (aligned a #x0000000100000000)
  (not (and (bvule #x0000000100000000 a) (= (bvurem a #x0000000100000000) z)))))
(check-sat)
(pop 1)

; Case k=33; factor=#x0000000200000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_33:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000200000000) (distinct a z) (aligned a #x0000000200000000)
  (not (and (bvule #x0000000200000000 a) (= (bvurem a #x0000000200000000) z)))))
(check-sat)
(pop 1)

; Case k=34; factor=#x0000000400000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_34:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000400000000) (distinct a z) (aligned a #x0000000400000000)
  (not (and (bvule #x0000000400000000 a) (= (bvurem a #x0000000400000000) z)))))
(check-sat)
(pop 1)

; Case k=35; factor=#x0000000800000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_35:expect_unsat")
(push 1)
(assert (and (pow2 #x0000000800000000) (distinct a z) (aligned a #x0000000800000000)
  (not (and (bvule #x0000000800000000 a) (= (bvurem a #x0000000800000000) z)))))
(check-sat)
(pop 1)

; Case k=36; factor=#x0000001000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_36:expect_unsat")
(push 1)
(assert (and (pow2 #x0000001000000000) (distinct a z) (aligned a #x0000001000000000)
  (not (and (bvule #x0000001000000000 a) (= (bvurem a #x0000001000000000) z)))))
(check-sat)
(pop 1)

; Case k=37; factor=#x0000002000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_37:expect_unsat")
(push 1)
(assert (and (pow2 #x0000002000000000) (distinct a z) (aligned a #x0000002000000000)
  (not (and (bvule #x0000002000000000 a) (= (bvurem a #x0000002000000000) z)))))
(check-sat)
(pop 1)

; Case k=38; factor=#x0000004000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_38:expect_unsat")
(push 1)
(assert (and (pow2 #x0000004000000000) (distinct a z) (aligned a #x0000004000000000)
  (not (and (bvule #x0000004000000000 a) (= (bvurem a #x0000004000000000) z)))))
(check-sat)
(pop 1)

; Case k=39; factor=#x0000008000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_39:expect_unsat")
(push 1)
(assert (and (pow2 #x0000008000000000) (distinct a z) (aligned a #x0000008000000000)
  (not (and (bvule #x0000008000000000 a) (= (bvurem a #x0000008000000000) z)))))
(check-sat)
(pop 1)

; Case k=40; factor=#x0000010000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_40:expect_unsat")
(push 1)
(assert (and (pow2 #x0000010000000000) (distinct a z) (aligned a #x0000010000000000)
  (not (and (bvule #x0000010000000000 a) (= (bvurem a #x0000010000000000) z)))))
(check-sat)
(pop 1)

; Case k=41; factor=#x0000020000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_41:expect_unsat")
(push 1)
(assert (and (pow2 #x0000020000000000) (distinct a z) (aligned a #x0000020000000000)
  (not (and (bvule #x0000020000000000 a) (= (bvurem a #x0000020000000000) z)))))
(check-sat)
(pop 1)

; Case k=42; factor=#x0000040000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_42:expect_unsat")
(push 1)
(assert (and (pow2 #x0000040000000000) (distinct a z) (aligned a #x0000040000000000)
  (not (and (bvule #x0000040000000000 a) (= (bvurem a #x0000040000000000) z)))))
(check-sat)
(pop 1)

; Case k=43; factor=#x0000080000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_43:expect_unsat")
(push 1)
(assert (and (pow2 #x0000080000000000) (distinct a z) (aligned a #x0000080000000000)
  (not (and (bvule #x0000080000000000 a) (= (bvurem a #x0000080000000000) z)))))
(check-sat)
(pop 1)

; Case k=44; factor=#x0000100000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_44:expect_unsat")
(push 1)
(assert (and (pow2 #x0000100000000000) (distinct a z) (aligned a #x0000100000000000)
  (not (and (bvule #x0000100000000000 a) (= (bvurem a #x0000100000000000) z)))))
(check-sat)
(pop 1)

; Case k=45; factor=#x0000200000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_45:expect_unsat")
(push 1)
(assert (and (pow2 #x0000200000000000) (distinct a z) (aligned a #x0000200000000000)
  (not (and (bvule #x0000200000000000 a) (= (bvurem a #x0000200000000000) z)))))
(check-sat)
(pop 1)

; Case k=46; factor=#x0000400000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_46:expect_unsat")
(push 1)
(assert (and (pow2 #x0000400000000000) (distinct a z) (aligned a #x0000400000000000)
  (not (and (bvule #x0000400000000000 a) (= (bvurem a #x0000400000000000) z)))))
(check-sat)
(pop 1)

; Case k=47; factor=#x0000800000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_47:expect_unsat")
(push 1)
(assert (and (pow2 #x0000800000000000) (distinct a z) (aligned a #x0000800000000000)
  (not (and (bvule #x0000800000000000 a) (= (bvurem a #x0000800000000000) z)))))
(check-sat)
(pop 1)

; Case k=48; factor=#x0001000000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_48:expect_unsat")
(push 1)
(assert (and (pow2 #x0001000000000000) (distinct a z) (aligned a #x0001000000000000)
  (not (and (bvule #x0001000000000000 a) (= (bvurem a #x0001000000000000) z)))))
(check-sat)
(pop 1)

; Case k=49; factor=#x0002000000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_49:expect_unsat")
(push 1)
(assert (and (pow2 #x0002000000000000) (distinct a z) (aligned a #x0002000000000000)
  (not (and (bvule #x0002000000000000 a) (= (bvurem a #x0002000000000000) z)))))
(check-sat)
(pop 1)

; Case k=50; factor=#x0004000000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_50:expect_unsat")
(push 1)
(assert (and (pow2 #x0004000000000000) (distinct a z) (aligned a #x0004000000000000)
  (not (and (bvule #x0004000000000000 a) (= (bvurem a #x0004000000000000) z)))))
(check-sat)
(pop 1)

; Case k=51; factor=#x0008000000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_51:expect_unsat")
(push 1)
(assert (and (pow2 #x0008000000000000) (distinct a z) (aligned a #x0008000000000000)
  (not (and (bvule #x0008000000000000 a) (= (bvurem a #x0008000000000000) z)))))
(check-sat)
(pop 1)

; Case k=52; factor=#x0010000000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_52:expect_unsat")
(push 1)
(assert (and (pow2 #x0010000000000000) (distinct a z) (aligned a #x0010000000000000)
  (not (and (bvule #x0010000000000000 a) (= (bvurem a #x0010000000000000) z)))))
(check-sat)
(pop 1)

; Case k=53; factor=#x0020000000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_53:expect_unsat")
(push 1)
(assert (and (pow2 #x0020000000000000) (distinct a z) (aligned a #x0020000000000000)
  (not (and (bvule #x0020000000000000 a) (= (bvurem a #x0020000000000000) z)))))
(check-sat)
(pop 1)

; Case k=54; factor=#x0040000000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_54:expect_unsat")
(push 1)
(assert (and (pow2 #x0040000000000000) (distinct a z) (aligned a #x0040000000000000)
  (not (and (bvule #x0040000000000000 a) (= (bvurem a #x0040000000000000) z)))))
(check-sat)
(pop 1)

; Case k=55; factor=#x0080000000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_55:expect_unsat")
(push 1)
(assert (and (pow2 #x0080000000000000) (distinct a z) (aligned a #x0080000000000000)
  (not (and (bvule #x0080000000000000 a) (= (bvurem a #x0080000000000000) z)))))
(check-sat)
(pop 1)

; Case k=56; factor=#x0100000000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_56:expect_unsat")
(push 1)
(assert (and (pow2 #x0100000000000000) (distinct a z) (aligned a #x0100000000000000)
  (not (and (bvule #x0100000000000000 a) (= (bvurem a #x0100000000000000) z)))))
(check-sat)
(pop 1)

; Case k=57; factor=#x0200000000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_57:expect_unsat")
(push 1)
(assert (and (pow2 #x0200000000000000) (distinct a z) (aligned a #x0200000000000000)
  (not (and (bvule #x0200000000000000 a) (= (bvurem a #x0200000000000000) z)))))
(check-sat)
(pop 1)

; Case k=58; factor=#x0400000000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_58:expect_unsat")
(push 1)
(assert (and (pow2 #x0400000000000000) (distinct a z) (aligned a #x0400000000000000)
  (not (and (bvule #x0400000000000000 a) (= (bvurem a #x0400000000000000) z)))))
(check-sat)
(pop 1)

; Case k=59; factor=#x0800000000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_59:expect_unsat")
(push 1)
(assert (and (pow2 #x0800000000000000) (distinct a z) (aligned a #x0800000000000000)
  (not (and (bvule #x0800000000000000 a) (= (bvurem a #x0800000000000000) z)))))
(check-sat)
(pop 1)

; Case k=60; factor=#x1000000000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_60:expect_unsat")
(push 1)
(assert (and (pow2 #x1000000000000000) (distinct a z) (aligned a #x1000000000000000)
  (not (and (bvule #x1000000000000000 a) (= (bvurem a #x1000000000000000) z)))))
(check-sat)
(pop 1)

; Case k=61; factor=#x2000000000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_61:expect_unsat")
(push 1)
(assert (and (pow2 #x2000000000000000) (distinct a z) (aligned a #x2000000000000000)
  (not (and (bvule #x2000000000000000 a) (= (bvurem a #x2000000000000000) z)))))
(check-sat)
(pop 1)

; Case k=62; factor=#x4000000000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_62:expect_unsat")
(push 1)
(assert (and (pow2 #x4000000000000000) (distinct a z) (aligned a #x4000000000000000)
  (not (and (bvule #x4000000000000000 a) (= (bvurem a #x4000000000000000) z)))))
(check-sat)
(pop 1)

; Case k=63; factor=#x8000000000000000; original assertion with four free-factor occurrences substituted.
(echo "gcd:terminal_factor_divides:onehot_63:expect_unsat")
(push 1)
(assert (and (pow2 #x8000000000000000) (distinct a z) (aligned a #x8000000000000000)
  (not (and (bvule #x8000000000000000 a) (= (bvurem a #x8000000000000000) z)))))
(check-sat)
(pop 1)
