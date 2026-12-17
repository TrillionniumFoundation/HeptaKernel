; SPDX-License-Identifier: MIT
; Conditional bit-vector arithmetic only. Source-only: no solver invocation.
; Frozen HIA: 98ed4ffda574db32ef7db56fb673da158de340f7.
; C premise: signed 64-bit subtraction and unary negation wrap modulo 2^64;
; int/unsigned int are 32 bits and usual arithmetic conversions apply.
; C_ predicates use signed bit-vector order. H_ predicates model the frozen
; unsigned-XOR HIA operations independently. No HIA parser/model is invoked.
(set-logic QF_BV)
(set-option :produce-models true)
(define-fun Z () (_ BitVec 64) #x0000000000000000)
(define-fun O () (_ BitVec 64) #x0000000000000001)
(define-fun M () (_ BitVec 64) #xffffffffffffffff)
(define-fun S () (_ BitVec 64) #x8000000000000000)
(declare-fun c () (_ BitVec 64))
(declare-fun r () (_ BitVec 64))
(declare-fun b () (_ BitVec 64))
(declare-fun n () (_ BitVec 64))
(declare-fun x () (_ BitVec 64))
(declare-fun y () (_ BitVec 64))
(declare-fun precise () (_ BitVec 64))
(declare-fun batch_hi () (_ BitVec 32))
(declare-fun cpu_hi () (_ BitVec 32))

; Linux side: batch is s32, n is unsigned int; their product is unsigned32.
; A signed32 -> unsigned32 conversion preserves the same low32 bit pattern.
(define-fun C_product ((bw (_ BitVec 64)) (nw (_ BitVec 64))) (_ BitVec 64)
  ((_ zero_extend 32)
    (bvmul ((_ extract 31 0) bw) ((_ extract 31 0) nw))))
(define-fun C_abs_wrap ((d (_ BitVec 64))) (_ BitVec 64)
  (ite (bvslt d Z) (bvneg d) d))
(define-fun C_fast ((cc (_ BitVec 64)) (rr (_ BitVec 64))
                   (bw (_ BitVec 64)) (nw (_ BitVec 64))) Bool
  (bvsgt (C_abs_wrap (bvsub cc rr)) (C_product bw nw)))
(define-fun C_exact ((cc (_ BitVec 64)) (rr (_ BitVec 64))) (_ BitVec 64)
  (ite (bvsgt cc rr) O (ite (bvslt cc rr) M Z)))
(define-fun C_plan ((cc (_ BitVec 64)) (rr (_ BitVec 64))
                   (bw (_ BitVec 64)) (nw (_ BitVec 64))) (_ BitVec 128)
  (ite (C_fast cc rr bw nw)
    (concat Z (ite (bvsgt cc rr) O M))
    (concat O Z)))

; HIA side: truncating casts, u32 multiply, zero extension, sub.wrap,
; unsigned sign detection, sub.wrap(0,d), and unsigned XOR-order comparison.
(define-fun H_product ((bw (_ BitVec 64)) (nw (_ BitVec 64))) (_ BitVec 64)
  (concat #x00000000
    (bvmul ((_ extract 31 0) bw) ((_ extract 31 0) nw))))
(define-fun H_abs_wrap ((d (_ BitVec 64))) (_ BitVec 64)
  (ite (bvuge d S) (bvsub Z d) d))
(define-fun H_fast ((cc (_ BitVec 64)) (rr (_ BitVec 64))
                   (bw (_ BitVec 64)) (nw (_ BitVec 64))) Bool
  (bvult (bvxor (H_product bw nw) S)
         (bvxor (H_abs_wrap (bvsub cc rr)) S)))
(define-fun H_exact ((cc (_ BitVec 64)) (rr (_ BitVec 64))) (_ BitVec 64)
  (ite (bvult (bvxor rr S) (bvxor cc S)) O
    (ite (bvult (bvxor cc S) (bvxor rr S)) M Z)))
(define-fun H_plan ((cc (_ BitVec 64)) (rr (_ BitVec 64))
                   (bw (_ BitVec 64)) (nw (_ BitVec 64))) (_ BitVec 128)
  (ite (H_fast cc rr bw nw)
    (concat Z (ite (bvult (bvxor rr S) (bvxor cc S)) O M))
    (concat O Z)))

; Thirteen full-domain counterexample queries; expected answer unsat; expected answers are mathematical obligations, never observed results.

; Signed64 less-than equals unsigned less-than after toggling bit63.
(echo "Q01_signed_order")
(push 1)
(assert (distinct (bvslt x y) (bvult (bvxor x S) (bvxor y S))))
(check-sat)
(pop 1)

; Signed negativity equals the frozen unsigned >=2^63 sign test.
(echo "Q02_negative_test")
(push 1)
(assert (distinct (bvslt x Z) (bvuge x S)))
(check-sat)
(pop 1)

; Conditional signed modular negation equals the HIA magnitude for every64-bit pattern, including MIN.
(echo "Q03_abs_wrap")
(push 1)
(assert (distinct (C_abs_wrap x) (H_abs_wrap x)))
(check-sat)
(pop 1)

; Zero-extended unsigned32 product equals HIA cast/multiply/extension, including all low32 bits and all irrelevant high bits.
(echo "Q04_unsigned32_product")
(push 1)
(assert (distinct (C_product b n) (H_product b n)))
(check-sat)
(pop 1)

; The strict signed threshold agrees for every count,rhs,batch word and CPU word.
(echo "Q05_threshold")
(push 1)
(assert (distinct (C_fast c r b n) (H_fast c r b n)))
(check-sat)
(pop 1)

; The complete route64/result64 pair agrees over the full four-word input domain.
(echo "Q06_plan_pair")
(push 1)
(assert (distinct (C_plan c r b n) (H_plan c r b n)))
(check-sat)
(pop 1)

; Exact/UP signed comparison agrees over all count and rhs bit patterns.
(echo "Q07_exact_compare")
(push 1)
(assert (distinct (C_exact c r) (H_exact c r)))
(check-sat)
(pop 1)

; Any modular delta equal to MIN retains magnitude MIN and cannot pass any unsigned32-derived threshold.
(echo "Q08_MIN_is_slow")
(push 1)
(assert (and (= (bvsub c r) S)
  (or (distinct (C_abs_wrap (bvsub c r)) S)
      (distinct (H_abs_wrap (bvsub c r)) S)
      (C_fast c r b n) (H_fast c r b n)
      (distinct (C_plan c r b n) (concat O Z))
      (distinct (H_plan c r b n) (concat O Z)))))
(check-sat)
(pop 1)

; Equal rough count and rhs cannot take the rough branch, even when threshold is0.
(echo "Q09_equal_count_is_slow")
(push 1)
(assert (and (= c r)
  (or (C_fast c r b n) (H_fast c r b n)
      (distinct (C_plan c r b n) (concat O Z))
      (distinct (H_plan c r b n) (concat O Z)))))
(check-sat)
(pop 1)

; Magnitude equal to threshold never satisfies the strict fast test.
(echo "Q10_threshold_equality_is_slow")
(push 1)
(assert (and (= (C_abs_wrap (bvsub c r)) (C_product b n))
  (or (C_fast c r b n) (H_fast c r b n))))
(check-sat)
(pop 1)

; A HIA fast decision cannot have equal operands or a zero result.
(echo "Q11_fast_result_nonzero")
(push 1)
(assert (and (H_fast c r b n)
  (or (= c r) (= ((_ extract 63 0) (H_plan c r b n)) Z)
      (distinct ((_ extract 127 64) (H_plan c r b n)) Z))))
(check-sat)
(pop 1)

; Replacing batch/CPU high32 bits leaves both full plan pairs unchanged.
(echo "Q12_high32_irrelevance")
(push 1)
(assert (or
  (distinct (C_plan c r b n)
            (C_plan c r (concat batch_hi ((_ extract 31 0) b))
                        (concat cpu_hi ((_ extract 31 0) n))))
  (distinct (H_plan c r b n)
            (H_plan c r (concat batch_hi ((_ extract 31 0) b))
                        (concat cpu_hi ((_ extract 31 0) n))))))
(check-sat)
(pop 1)

; If the same authentic raw precise sum is later supplied, source control composition agrees; no claim that such a sum was actually captured.
(echo "Q13_conditional_precise_composition")
(push 1)
(assert (distinct
  (ite (C_fast c r b n) (ite (bvsgt c r) O M) (C_exact precise r))
  (ite (= ((_ extract 127 64) (H_plan c r b n)) Z)
       ((_ extract 63 0) (H_plan c r b n))
       (H_exact precise r))))
(check-sat)
(pop 1)

(exit)
