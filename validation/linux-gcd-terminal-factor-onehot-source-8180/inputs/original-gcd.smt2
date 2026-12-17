; SPDX-License-Identifier: GPL-2.0-only
; Linux LP64 gcd local word obligations and fixed negative controls.
; SOURCE_ONLY: expected answers below are not solver results.
; Whole-loop gcd preservation and termination are proved separately by integer induction.
(set-logic QF_BV)
(set-option :print-success false)
(declare-fun a () (_ BitVec 64))
(declare-fun b () (_ BitVec 64))
(declare-fun factor () (_ BitVec 64))
(declare-fun hi () (_ BitVec 64))
(declare-fun lo () (_ BitVec 64))
(define-fun z () (_ BitVec 64) #x0000000000000000)
(define-fun one () (_ BitVec 64) #x0000000000000001)
(define-fun lowbit ((v (_ BitVec 64))) (_ BitVec 64)
  (bvand v (bvsub z v)))
(define-fun independent-lowbit ((v (_ BitVec 64))) (_ BitVec 64)
  (ite (= ((_ extract 0 0) v) #b1) #x0000000000000001 (ite (= ((_ extract 1 1) v) #b1) #x0000000000000002 (ite (= ((_ extract 2 2) v) #b1) #x0000000000000004 (ite (= ((_ extract 3 3) v) #b1) #x0000000000000008 (ite (= ((_ extract 4 4) v) #b1) #x0000000000000010 (ite (= ((_ extract 5 5) v) #b1) #x0000000000000020 (ite (= ((_ extract 6 6) v) #b1) #x0000000000000040 (ite (= ((_ extract 7 7) v) #b1) #x0000000000000080 (ite (= ((_ extract 8 8) v) #b1) #x0000000000000100 (ite (= ((_ extract 9 9) v) #b1) #x0000000000000200 (ite (= ((_ extract 10 10) v) #b1) #x0000000000000400 (ite (= ((_ extract 11 11) v) #b1) #x0000000000000800 (ite (= ((_ extract 12 12) v) #b1) #x0000000000001000 (ite (= ((_ extract 13 13) v) #b1) #x0000000000002000 (ite (= ((_ extract 14 14) v) #b1) #x0000000000004000 (ite (= ((_ extract 15 15) v) #b1) #x0000000000008000 (ite (= ((_ extract 16 16) v) #b1) #x0000000000010000 (ite (= ((_ extract 17 17) v) #b1) #x0000000000020000 (ite (= ((_ extract 18 18) v) #b1) #x0000000000040000 (ite (= ((_ extract 19 19) v) #b1) #x0000000000080000 (ite (= ((_ extract 20 20) v) #b1) #x0000000000100000 (ite (= ((_ extract 21 21) v) #b1) #x0000000000200000 (ite (= ((_ extract 22 22) v) #b1) #x0000000000400000 (ite (= ((_ extract 23 23) v) #b1) #x0000000000800000 (ite (= ((_ extract 24 24) v) #b1) #x0000000001000000 (ite (= ((_ extract 25 25) v) #b1) #x0000000002000000 (ite (= ((_ extract 26 26) v) #b1) #x0000000004000000 (ite (= ((_ extract 27 27) v) #b1) #x0000000008000000 (ite (= ((_ extract 28 28) v) #b1) #x0000000010000000 (ite (= ((_ extract 29 29) v) #b1) #x0000000020000000 (ite (= ((_ extract 30 30) v) #b1) #x0000000040000000 (ite (= ((_ extract 31 31) v) #b1) #x0000000080000000 (ite (= ((_ extract 32 32) v) #b1) #x0000000100000000 (ite (= ((_ extract 33 33) v) #b1) #x0000000200000000 (ite (= ((_ extract 34 34) v) #b1) #x0000000400000000 (ite (= ((_ extract 35 35) v) #b1) #x0000000800000000 (ite (= ((_ extract 36 36) v) #b1) #x0000001000000000 (ite (= ((_ extract 37 37) v) #b1) #x0000002000000000 (ite (= ((_ extract 38 38) v) #b1) #x0000004000000000 (ite (= ((_ extract 39 39) v) #b1) #x0000008000000000 (ite (= ((_ extract 40 40) v) #b1) #x0000010000000000 (ite (= ((_ extract 41 41) v) #b1) #x0000020000000000 (ite (= ((_ extract 42 42) v) #b1) #x0000040000000000 (ite (= ((_ extract 43 43) v) #b1) #x0000080000000000 (ite (= ((_ extract 44 44) v) #b1) #x0000100000000000 (ite (= ((_ extract 45 45) v) #b1) #x0000200000000000 (ite (= ((_ extract 46 46) v) #b1) #x0000400000000000 (ite (= ((_ extract 47 47) v) #b1) #x0000800000000000 (ite (= ((_ extract 48 48) v) #b1) #x0001000000000000 (ite (= ((_ extract 49 49) v) #b1) #x0002000000000000 (ite (= ((_ extract 50 50) v) #b1) #x0004000000000000 (ite (= ((_ extract 51 51) v) #b1) #x0008000000000000 (ite (= ((_ extract 52 52) v) #b1) #x0010000000000000 (ite (= ((_ extract 53 53) v) #b1) #x0020000000000000 (ite (= ((_ extract 54 54) v) #b1) #x0040000000000000 (ite (= ((_ extract 55 55) v) #b1) #x0080000000000000 (ite (= ((_ extract 56 56) v) #b1) #x0100000000000000 (ite (= ((_ extract 57 57) v) #b1) #x0200000000000000 (ite (= ((_ extract 58 58) v) #b1) #x0400000000000000 (ite (= ((_ extract 59 59) v) #b1) #x0800000000000000 (ite (= ((_ extract 60 60) v) #b1) #x1000000000000000 (ite (= ((_ extract 61 61) v) #b1) #x2000000000000000 (ite (= ((_ extract 62 62) v) #b1) #x4000000000000000 (ite (= ((_ extract 63 63) v) #b1) #x8000000000000000 #x0000000000000000)))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))
(define-fun pow2 ((r (_ BitVec 64))) Bool
  (and (distinct r z) (= (bvand r (bvsub r one)) z)))
(define-fun aligned ((v (_ BitVec 64)) (r (_ BitVec 64))) Bool
  (= (bvand v (bvsub r one)) z))
(define-fun normalized ((v (_ BitVec 64)) (r (_ BitVec 64))) Bool
  (and (pow2 r) (distinct v z) (aligned v r) (distinct (bvand v r) z)))
(define-fun ordered () Bool
  (and (normalized hi factor) (normalized lo factor) (bvugt hi lo)))
(define-fun delta () (_ BitVec 64) (bvsub hi lo))
(define-fun half () (_ BitVec 64) (bvlshr delta one))
(define-fun adjust-needed () Bool (distinct (bvand half factor) z))
(define-fun adjusted () (_ BitVec 64) (ite adjust-needed (bvadd half lo) half))
(define-fun next-a () (_ BitVec 64) (bvlshr adjusted one))
(define-fun wide ((v (_ BitVec 64))) (_ BitVec 65) ((_ zero_extend 1) v))
(define-fun wide-ref-next () (_ BitVec 65)
  (ite (distinct (bvand delta (bvshl factor one)) z)
       (bvlshr (bvadd (wide hi) (wide lo)) (_ bv2 65))
       (bvlshr (bvsub (wide hi) (wide lo)) (_ bv2 65))))

; UNSAT is an expected result, not an observation.
(echo "gcd:lowbit_reference:expect_unsat")
(push 1)
(assert (not (= (lowbit a) (independent-lowbit a))))
(check-sat)
(pop 1)

; UNSAT is an expected result, not an observation.
(echo "gcd:initial_factor_properties:expect_unsat")
(push 1)
(assert (and (distinct a z) (distinct b z)
  (let ((r (lowbit (bvor a b))))
    (not (and (pow2 r) (aligned a r) (aligned b r)
      (or (distinct (bvand a r) z) (distinct (bvand b r) z))
      (bvule r a) (bvule r b))))))
(check-sat)
(pop 1)

; UNSAT is an expected result, not an observation.
(echo "gcd:logical_shift_is_unsigned_division:expect_unsat")
(push 1)
(assert (not (= (bvlshr a one) (bvudiv a #x0000000000000002))))
(check-sat)
(pop 1)

; UNSAT is an expected result, not an observation.
(echo "gcd:normalization_progress:expect_unsat")
(push 1)
(assert (and (pow2 factor) (distinct a z) (aligned a factor) (= (bvand a factor) z)
  (let ((h (bvlshr a one)))
    (not (and (distinct h z) (aligned h factor) (bvult h a)
      (= (bvshl (wide h) (_ bv1 65)) (wide a)))))))
(check-sat)
(pop 1)

; UNSAT is an expected result, not an observation.
(echo "gcd:normalization_common_factor:expect_unsat")
(push 1)
(assert (and (pow2 factor) (distinct a z) (aligned a factor) (= (bvand a factor) z)
  (normalized b factor)
  (not (= (lowbit (bvor (bvlshr a one) b)) factor))))
(check-sat)
(pop 1)

; UNSAT is an expected result, not an observation.
(echo "gcd:sort_preserves_pair:expect_unsat")
(push 1)
(assert (and (normalized a factor) (normalized b factor) (distinct a b)
  (let ((h (ite (bvult a b) b a)) (l (ite (bvult a b) a b)))
    (not (and (normalized h factor) (normalized l factor) (bvugt h l)
      (= (bvadd (wide h) (wide l)) (bvadd (wide a) (wide b))))))))
(check-sat)
(pop 1)

; UNSAT is an expected result, not an observation.
(echo "gcd:ordered_difference:expect_unsat")
(push 1)
(assert (and ordered
  (not (and (distinct delta z) (aligned delta factor) (= (bvand delta factor) z)
    (= (wide delta) (bvsub (wide hi) (wide lo)))))))
(check-sat)
(pop 1)

; UNSAT is an expected result, not an observation.
(echo "gcd:half_difference:expect_unsat")
(push 1)
(assert (and ordered
  (not (and (distinct half z) (aligned half factor)
    (= (bvshl (wide half) (_ bv1 65)) (wide delta)) (bvult half hi)))))
(check-sat)
(pop 1)

; UNSAT is an expected result, not an observation.
(echo "gcd:conditional_add_no_wrap:expect_unsat")
(push 1)
(assert (and ordered
  (not (and (= (wide (bvadd half lo)) (bvadd (wide half) (wide lo)))
    (bvult (bvadd half lo) hi)
    (bvult (bvadd (wide half) (wide lo)) (_ bv18446744073709551616 65))))))
(check-sat)
(pop 1)

; UNSAT is an expected result, not an observation.
(echo "gcd:adjusted_even_and_nonzero:expect_unsat")
(push 1)
(assert (and ordered
  (not (and (distinct adjusted z) (aligned adjusted factor)
    (= (bvand adjusted factor) z)
    (bvult adjusted hi)))))
(check-sat)
(pop 1)

; UNSAT is an expected result, not an observation.
(echo "gcd:next_positive_factor_and_rank:expect_unsat")
(push 1)
(assert (and ordered
  (not (and (distinct next-a z) (aligned next-a factor)
    (= (lowbit (bvor next-a lo)) factor)
    (bvult next-a hi)
    (bvult (bvadd (wide next-a) (wide lo)) (bvadd (wide hi) (wide lo)))))))
(check-sat)
(pop 1)

; UNSAT is an expected result, not an observation.
(echo "gcd:independent_wide_round_formula:expect_unsat")
(push 1)
(assert (and ordered (not (= (wide next-a) wide-ref-next))))
(check-sat)
(pop 1)

; UNSAT is an expected result, not an observation.
(echo "gcd:terminal_factor_divides:expect_unsat")
(push 1)
(assert (and (pow2 factor) (distinct a z) (aligned a factor)
  (not (and (bvule factor a) (= (bvurem a factor) z)))))
(check-sat)
(pop 1)

; UNSAT is an expected result, not an observation.
(echo "gcd:zero_case_preserves_full_word:expect_unsat")
(push 1)
(assert (and (or (= a z) (= b z))
  (not (= (bvor a b) (ite (= a z) b a)))))
(check-sat)
(pop 1)

; SAT is an expected result, not an observation.
(echo "gcd:negative_zero_return_and:expect_sat")
(push 1)
(assert (and (= a z) (= b #xffffffffffffffff)
  (distinct (bvor a b) (bvand a b))))
(check-sat)
(pop 1)

; SAT is an expected result, not an observation.
(echo "gcd:negative_missing_lowbit_isolation:expect_sat")
(push 1)
(assert (and (= a #x0000000000000006) (= b #x000000000000000a)
  (distinct (lowbit (bvor a b)) (bvor a b))))
(check-sat)
(pop 1)

; SAT is an expected result, not an observation.
(echo "gcd:negative_omitted_conditional_add:expect_sat")
(push 1)
(assert (and (= hi #x0000000000000005) (= lo #x0000000000000003) (= factor one)
  ordered (= next-a #x0000000000000002)
  (= (bvlshr half one) z)
  (distinct next-a (bvlshr half one))))
(check-sat)
(pop 1)

; SAT is an expected result, not an observation.
(echo "gcd:negative_signed_order:expect_sat")
(push 1)
(assert (and (= a #x8000000000000001) (= b #x0000000000000003)
  (distinct (ite (bvult a b) b a) (ite (bvslt a b) b a))))
(check-sat)
(pop 1)

; SAT is an expected result, not an observation.
(echo "gcd:negative_second_shift_by_two:expect_sat")
(push 1)
(assert (and (= hi #x0000000000000009) (= lo #x0000000000000003) (= factor one)
  ordered (= next-a #x0000000000000003)
  (= (bvlshr adjusted #x0000000000000002) one)
  (distinct next-a (bvlshr adjusted #x0000000000000002))))
(check-sat)
(pop 1)
(exit)
