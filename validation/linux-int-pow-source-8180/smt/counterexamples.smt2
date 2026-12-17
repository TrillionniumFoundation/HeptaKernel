; SOURCE_ONLY: no solver, HIA evaluator or candidate has run.
; HIA a8eeb1594398c38d56df8b5bdb9f70d628c7002a.
; Linux lib/math/int_pow.c 0cf426e69bdaae6d26058fb19e5ddf1c3ad3421c.
; These local word/progress obligations complement the mathematical modular
; exponentiation induction. No unconstrained SMT power function is assumed.
(set-logic QF_BV)
(set-option :produce-models true)
(declare-fun base () (_ BitVec 64))
(declare-fun acc () (_ BitVec 64))
(declare-fun exponent () (_ BitVec 32))
(define-fun odd ((e (_ BitVec 32))) Bool
  (distinct (bvand e (_ bv1 32)) (_ bv0 32)))
(define-fun step_result ((r (_ BitVec 64)) (b (_ BitVec 64)) (e (_ BitVec 32))) (_ BitVec 64)
  (ite (odd e) (bvmul r b) r))
(define-fun step_exponent ((e (_ BitVec 32))) (_ BitVec 32)
  (bvlshr e (_ bv1 32)))
(define-fun step_base ((b (_ BitVec 64))) (_ BitVec 64)
  (bvmul b b))
; Independent width reference: exact128-bit product, then its low64 bits.
(define-fun wide_product_low ((a (_ BitVec 64)) (b (_ BitVec 64))) (_ BitVec 64)
  ((_ extract 63 0) (bvmul ((_ zero_extend 64) a) ((_ zero_extend 64) b))))
; Original C's result assignment precedes exponent shift and base square.
(define-fun C_result ((r (_ BitVec 64)) (b (_ BitVec 64)) (e (_ BitVec 32))) (_ BitVec 64)
  (ite (= ((_ extract 0 0) e) #b1) (bvmul r b) r))
(define-fun C_exponent ((e (_ BitVec 32))) (_ BitVec 32)
  (bvlshr e (_ bv1 32)))
(define-fun C_base ((b (_ BitVec 64))) (_ BitVec 64)
  (bvmul b b))

; QUERY 1 full_u32_parity_and_exact_wide_decomposition
(push 1)
(assert (or
  (distinct (odd exponent) (= ((_ extract 0 0) exponent) #b1))
  (distinct ((_ zero_extend 1) exponent)
    (bvadd (bvshl ((_ zero_extend 1) (step_exponent exponent)) (_ bv1 33))
           ((_ zero_extend 32) ((_ extract 0 0) exponent))))))
(check-sat)
(pop 1)

; QUERY 2 strict_progress_for_every_positive_exponent
(push 1)
(assert (distinct exponent (_ bv0 32)))
(assert (not (bvult (step_exponent exponent) exponent)))
(check-sat)
(pop 1)

; QUERY 3 thirty_two_logical_advances_reach_zero
(push 1)
(assert (distinct (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent (step_exponent exponent)))))))))))))))))))))))))))))))) (_ bv0 32)))
(check-sat)
(pop 1)

; QUERY 4 wrapping_product_equals_low_exact128_product
(push 1)
(assert (distinct (bvmul acc base) (wide_product_low acc base)))
(check-sat)
(pop 1)

; QUERY 5 complete_HIA_and_C_one_round_word_state
(push 1)
(assert (distinct exponent (_ bv0 32)))
(assert (or
 (distinct (step_result acc base exponent) (C_result acc base exponent))
 (distinct (step_exponent exponent) (C_exponent exponent))
 (distinct (step_base base) (C_base base))))
(check-sat)
(pop 1)

; QUERY 6 all_base_words_at_exponent_one
(push 1)
(assert (distinct (step_result (_ bv1 64) base (_ bv1 32)) base))
(check-sat)
(pop 1)

; QUERY 7 all_base_words_at_exponent_two
(push 1)
(assert (distinct
 (step_result (step_result (_ bv1 64) base (_ bv2 32)) (step_base base) (_ bv1 32))
 (wide_product_low base base)))
(check-sat)
(pop 1)

; QUERY 8 all_base_words_at_exponent_three
(push 1)
(assert (distinct
 (step_result (step_result (_ bv1 64) base (_ bv3 32)) (step_base base) (_ bv1 32))
 ((_ extract 63 0)
   (bvmul (bvmul ((_ zero_extend 128) base) ((_ zero_extend 128) base))
           ((_ zero_extend 128) base)))))
(check-sat)
(pop 1)

; QUERY 9 base_one_is_a_round_fixed_point
(push 1)
(assert (or
 (distinct (step_result (_ bv1 64) (_ bv1 64) exponent) (_ bv1 64))
 (distinct (step_base (_ bv1 64)) (_ bv1 64))))
(check-sat)
(pop 1)

; QUERY 10 minus_one_first_round_reduces_to_parity_and_base_one
(push 1)
(assert (distinct exponent (_ bv0 32)))
(assert (or
 (distinct (step_base (_ bv18446744073709551615 64)) (_ bv1 64))
 (distinct (step_result (_ bv1 64) (_ bv18446744073709551615 64) exponent)
           (ite (odd exponent) (_ bv18446744073709551615 64) (_ bv1 64)))))
(check-sat)
(pop 1)

; QUERY 11 negative_inverted_odd_guard
(push 1)
(declare-fun fault_odd_base () (_ BitVec 64))
(assert (= fault_odd_base (_ bv3 64)))
(define-fun fault_odd_actual () (_ BitVec 64) (step_result (_ bv1 64) fault_odd_base (_ bv1 32)))
(define-fun fault_odd_mutant () (_ BitVec 64) (ite (not (odd (_ bv1 32))) fault_odd_base (_ bv1 64)))
(assert (distinct fault_odd_actual fault_odd_mutant))
(check-sat)
(get-value (fault_odd_base fault_odd_actual fault_odd_mutant))
(pop 1)

; QUERY 12 negative_double_instead_of_square
(push 1)
(declare-fun fault_square_base () (_ BitVec 64))
(assert (= fault_square_base (_ bv3 64)))
(define-fun fault_square_actual () (_ BitVec 64)
 (step_result (_ bv1 64) (step_base fault_square_base) (_ bv1 32)))
(define-fun fault_square_mutant () (_ BitVec 64)
 (step_result (_ bv1 64) (bvadd fault_square_base fault_square_base) (_ bv1 32)))
(assert (distinct fault_square_actual fault_square_mutant))
(check-sat)
(get-value (fault_square_base fault_square_actual fault_square_mutant))
(pop 1)

; QUERY 13 negative_truncate_base_to_u32
(push 1)
(declare-fun fault_width_base () (_ BitVec 64))
(assert (= fault_width_base (_ bv4294967296 64)))
(define-fun fault_width_actual () (_ BitVec 64) (step_result (_ bv1 64) fault_width_base (_ bv1 32)))
(define-fun fault_width_mutant () (_ BitVec 64) ((_ zero_extend 32) ((_ extract 31 0) fault_width_base)))
(assert (distinct fault_width_actual fault_width_mutant))
(check-sat)
(get-value (fault_width_base fault_width_actual fault_width_mutant))
(pop 1)

; QUERY 14 negative_arithmetic_exponent_shift
(push 1)
(declare-fun fault_shift_exponent () (_ BitVec 32))
(assert (= fault_shift_exponent (_ bv2147483648 32)))
(define-fun fault_shift_actual () (_ BitVec 32) (step_exponent fault_shift_exponent))
(define-fun fault_shift_mutant () (_ BitVec 32) (bvashr fault_shift_exponent (_ bv1 32)))
(assert (distinct fault_shift_actual fault_shift_mutant))
(check-sat)
(get-value (fault_shift_exponent fault_shift_actual fault_shift_mutant))
(pop 1)

; QUERY 15 negative_zero_result_initialization
(push 1)
(declare-fun fault_zero_exponent () (_ BitVec 32))
(assert (= fault_zero_exponent (_ bv0 32)))
(define-fun fault_zero_actual () (_ BitVec 64) (_ bv1 64))
(define-fun fault_zero_mutant () (_ BitVec 64) (_ bv0 64))
(assert (distinct fault_zero_actual fault_zero_mutant))
(check-sat)
(get-value (fault_zero_exponent fault_zero_actual fault_zero_mutant))
(pop 1)

(exit)
