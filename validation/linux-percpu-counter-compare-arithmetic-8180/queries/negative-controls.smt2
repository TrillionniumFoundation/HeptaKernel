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

; Four bounded negative-control witnesses; expected answer sat; expected answers are mathematical obligations, never observed results.

; MIN must be compared as negative after wrapped abs; unsigned-magnitude comparison would incorrectly be fast.
(echo "N01_unsigned_abs_MIN_is_wrong")
(push 1)
(assert (and (= c S) (= r Z) (= b Z) (= n Z)
  (distinct (C_fast c r b n)
            (bvugt (H_abs_wrap (bvsub c r)) (H_product b n)))))
(check-sat)
(pop 1)

; Correct u32 product is4294967294; incorrectly widened product is8589934590; magnitude4294967296 distinguishes them.
(echo "N02_multiply_at64_is_wrong")
(push 1)
(assert (and (= c #x0000000100000000) (= r Z)
     (= b #x00000000ffffffff) (= n #x0000000000000002)
  (distinct (C_fast c r b n)
    (bvsgt (C_abs_wrap (bvsub c r))
      (bvmul ((_ zero_extend 32) ((_ extract 31 0) b))
             ((_ zero_extend 32) ((_ extract 31 0) n)))))))
(check-sat)
(pop 1)

; Equality at5 must stay on the precise route.
(echo "N03_nonstrict_threshold_is_wrong")
(push 1)
(assert (and (= c #x0000000000000005) (= r Z)
     (= b #x0000000000000005) (= n O)
  (distinct (C_fast c r b n)
    (bvsge (C_abs_wrap (bvsub c r)) (C_product b n)))))
(check-sat)
(pop 1)

; MIN is signed less than0 but is not unsigned less than0.
(echo "N04_unsigned_count_order_is_wrong")
(push 1)
(assert (and (= x S) (= y Z) (distinct (bvslt x y) (bvult x y))))
(check-sat)
(pop 1)

(exit)
