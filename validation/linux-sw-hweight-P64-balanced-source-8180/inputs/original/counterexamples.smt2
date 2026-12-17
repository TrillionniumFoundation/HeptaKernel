; SOURCE_ONLY independent QF_BV counterexample queries. No result is claimed.
; HIA2fc055 unchanged. C0dfcaf fixed; effect encoding does not affect bitvector arithmetic.
(set-logic QF_BV)
(set-option :produce-models true)
(set-option :timeout 60000)
(define-fun hia8 ((x (_ BitVec 32))) (_ BitVec 32)
  (let ((pairs (bvsub x (bvand (bvlshr x (_ bv1 32)) (_ bv85 32)))))
    (let ((nibbles (bvadd (bvand pairs (_ bv51 32)) (bvand (bvlshr pairs (_ bv2 32)) (_ bv51 32)))))
    (bvand (bvadd nibbles (bvlshr nibbles (_ bv4 32))) (_ bv15 32)))))

(define-fun bits8 ((x (_ BitVec 32))) (_ BitVec 32)
  (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (_ bv0 32) ((_ zero_extend 31) ((_ extract 0 0) x))) ((_ zero_extend 31) ((_ extract 1 1) x))) ((_ zero_extend 31) ((_ extract 2 2) x))) ((_ zero_extend 31) ((_ extract 3 3) x))) ((_ zero_extend 31) ((_ extract 4 4) x))) ((_ zero_extend 31) ((_ extract 5 5) x))) ((_ zero_extend 31) ((_ extract 6 6) x))) ((_ zero_extend 31) ((_ extract 7 7) x))))

(define-fun hia16 ((x (_ BitVec 32))) (_ BitVec 32)
  (let ((pairs (bvsub x (bvand (bvlshr x (_ bv1 32)) (_ bv21845 32)))))
    (let ((nibbles (bvadd (bvand pairs (_ bv13107 32)) (bvand (bvlshr pairs (_ bv2 32)) (_ bv13107 32)))))
    (let ((byte_counts (bvand (bvadd nibbles (bvlshr nibbles (_ bv4 32))) (_ bv3855 32))))
    (let ((sum16 (bvadd byte_counts (bvlshr byte_counts (_ bv8 32)))))
    (bvand sum16 (_ bv255 32)))))))

(define-fun bits16 ((x (_ BitVec 32))) (_ BitVec 32)
  (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (_ bv0 32) ((_ zero_extend 31) ((_ extract 0 0) x))) ((_ zero_extend 31) ((_ extract 1 1) x))) ((_ zero_extend 31) ((_ extract 2 2) x))) ((_ zero_extend 31) ((_ extract 3 3) x))) ((_ zero_extend 31) ((_ extract 4 4) x))) ((_ zero_extend 31) ((_ extract 5 5) x))) ((_ zero_extend 31) ((_ extract 6 6) x))) ((_ zero_extend 31) ((_ extract 7 7) x))) ((_ zero_extend 31) ((_ extract 8 8) x))) ((_ zero_extend 31) ((_ extract 9 9) x))) ((_ zero_extend 31) ((_ extract 10 10) x))) ((_ zero_extend 31) ((_ extract 11 11) x))) ((_ zero_extend 31) ((_ extract 12 12) x))) ((_ zero_extend 31) ((_ extract 13 13) x))) ((_ zero_extend 31) ((_ extract 14 14) x))) ((_ zero_extend 31) ((_ extract 15 15) x))))

(define-fun hia32 ((x (_ BitVec 32))) (_ BitVec 32)
  (let ((pairs (bvsub x (bvand (bvlshr x (_ bv1 32)) (_ bv1431655765 32)))))
    (let ((nibbles (bvadd (bvand pairs (_ bv858993459 32)) (bvand (bvlshr pairs (_ bv2 32)) (_ bv858993459 32)))))
    (let ((byte_counts (bvand (bvadd nibbles (bvlshr nibbles (_ bv4 32))) (_ bv252645135 32))))
    (let ((sum16 (bvadd byte_counts (bvlshr byte_counts (_ bv8 32)))))
    (let ((sum32 (bvadd sum16 (bvlshr sum16 (_ bv16 32)))))
    (bvand sum32 (_ bv255 32))))))))

(define-fun bits32 ((x (_ BitVec 32))) (_ BitVec 32)
  (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (_ bv0 32) ((_ zero_extend 31) ((_ extract 0 0) x))) ((_ zero_extend 31) ((_ extract 1 1) x))) ((_ zero_extend 31) ((_ extract 2 2) x))) ((_ zero_extend 31) ((_ extract 3 3) x))) ((_ zero_extend 31) ((_ extract 4 4) x))) ((_ zero_extend 31) ((_ extract 5 5) x))) ((_ zero_extend 31) ((_ extract 6 6) x))) ((_ zero_extend 31) ((_ extract 7 7) x))) ((_ zero_extend 31) ((_ extract 8 8) x))) ((_ zero_extend 31) ((_ extract 9 9) x))) ((_ zero_extend 31) ((_ extract 10 10) x))) ((_ zero_extend 31) ((_ extract 11 11) x))) ((_ zero_extend 31) ((_ extract 12 12) x))) ((_ zero_extend 31) ((_ extract 13 13) x))) ((_ zero_extend 31) ((_ extract 14 14) x))) ((_ zero_extend 31) ((_ extract 15 15) x))) ((_ zero_extend 31) ((_ extract 16 16) x))) ((_ zero_extend 31) ((_ extract 17 17) x))) ((_ zero_extend 31) ((_ extract 18 18) x))) ((_ zero_extend 31) ((_ extract 19 19) x))) ((_ zero_extend 31) ((_ extract 20 20) x))) ((_ zero_extend 31) ((_ extract 21 21) x))) ((_ zero_extend 31) ((_ extract 22 22) x))) ((_ zero_extend 31) ((_ extract 23 23) x))) ((_ zero_extend 31) ((_ extract 24 24) x))) ((_ zero_extend 31) ((_ extract 25 25) x))) ((_ zero_extend 31) ((_ extract 26 26) x))) ((_ zero_extend 31) ((_ extract 27 27) x))) ((_ zero_extend 31) ((_ extract 28 28) x))) ((_ zero_extend 31) ((_ extract 29 29) x))) ((_ zero_extend 31) ((_ extract 30 30) x))) ((_ zero_extend 31) ((_ extract 31 31) x))))

(define-fun hia64 ((x (_ BitVec 64))) (_ BitVec 64)
  (let ((pairs (bvsub x (bvand (bvlshr x (_ bv1 64)) (_ bv6148914691236517205 64)))))
    (let ((nibbles (bvadd (bvand pairs (_ bv3689348814741910323 64)) (bvand (bvlshr pairs (_ bv2 64)) (_ bv3689348814741910323 64)))))
    (let ((byte_counts (bvand (bvadd nibbles (bvlshr nibbles (_ bv4 64))) (_ bv1085102592571150095 64))))
    (let ((sum16 (bvadd byte_counts (bvlshr byte_counts (_ bv8 64)))))
    (let ((sum32 (bvadd sum16 (bvlshr sum16 (_ bv16 64)))))
    (let ((sum64 (bvadd sum32 (bvlshr sum32 (_ bv32 64)))))
    (bvand sum64 (_ bv255 64)))))))))

(define-fun bits64 ((x (_ BitVec 64))) (_ BitVec 64)
  (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (bvadd (_ bv0 64) ((_ zero_extend 63) ((_ extract 0 0) x))) ((_ zero_extend 63) ((_ extract 1 1) x))) ((_ zero_extend 63) ((_ extract 2 2) x))) ((_ zero_extend 63) ((_ extract 3 3) x))) ((_ zero_extend 63) ((_ extract 4 4) x))) ((_ zero_extend 63) ((_ extract 5 5) x))) ((_ zero_extend 63) ((_ extract 6 6) x))) ((_ zero_extend 63) ((_ extract 7 7) x))) ((_ zero_extend 63) ((_ extract 8 8) x))) ((_ zero_extend 63) ((_ extract 9 9) x))) ((_ zero_extend 63) ((_ extract 10 10) x))) ((_ zero_extend 63) ((_ extract 11 11) x))) ((_ zero_extend 63) ((_ extract 12 12) x))) ((_ zero_extend 63) ((_ extract 13 13) x))) ((_ zero_extend 63) ((_ extract 14 14) x))) ((_ zero_extend 63) ((_ extract 15 15) x))) ((_ zero_extend 63) ((_ extract 16 16) x))) ((_ zero_extend 63) ((_ extract 17 17) x))) ((_ zero_extend 63) ((_ extract 18 18) x))) ((_ zero_extend 63) ((_ extract 19 19) x))) ((_ zero_extend 63) ((_ extract 20 20) x))) ((_ zero_extend 63) ((_ extract 21 21) x))) ((_ zero_extend 63) ((_ extract 22 22) x))) ((_ zero_extend 63) ((_ extract 23 23) x))) ((_ zero_extend 63) ((_ extract 24 24) x))) ((_ zero_extend 63) ((_ extract 25 25) x))) ((_ zero_extend 63) ((_ extract 26 26) x))) ((_ zero_extend 63) ((_ extract 27 27) x))) ((_ zero_extend 63) ((_ extract 28 28) x))) ((_ zero_extend 63) ((_ extract 29 29) x))) ((_ zero_extend 63) ((_ extract 30 30) x))) ((_ zero_extend 63) ((_ extract 31 31) x))) ((_ zero_extend 63) ((_ extract 32 32) x))) ((_ zero_extend 63) ((_ extract 33 33) x))) ((_ zero_extend 63) ((_ extract 34 34) x))) ((_ zero_extend 63) ((_ extract 35 35) x))) ((_ zero_extend 63) ((_ extract 36 36) x))) ((_ zero_extend 63) ((_ extract 37 37) x))) ((_ zero_extend 63) ((_ extract 38 38) x))) ((_ zero_extend 63) ((_ extract 39 39) x))) ((_ zero_extend 63) ((_ extract 40 40) x))) ((_ zero_extend 63) ((_ extract 41 41) x))) ((_ zero_extend 63) ((_ extract 42 42) x))) ((_ zero_extend 63) ((_ extract 43 43) x))) ((_ zero_extend 63) ((_ extract 44 44) x))) ((_ zero_extend 63) ((_ extract 45 45) x))) ((_ zero_extend 63) ((_ extract 46 46) x))) ((_ zero_extend 63) ((_ extract 47 47) x))) ((_ zero_extend 63) ((_ extract 48 48) x))) ((_ zero_extend 63) ((_ extract 49 49) x))) ((_ zero_extend 63) ((_ extract 50 50) x))) ((_ zero_extend 63) ((_ extract 51 51) x))) ((_ zero_extend 63) ((_ extract 52 52) x))) ((_ zero_extend 63) ((_ extract 53 53) x))) ((_ zero_extend 63) ((_ extract 54 54) x))) ((_ zero_extend 63) ((_ extract 55 55) x))) ((_ zero_extend 63) ((_ extract 56 56) x))) ((_ zero_extend 63) ((_ extract 57 57) x))) ((_ zero_extend 63) ((_ extract 58 58) x))) ((_ zero_extend 63) ((_ extract 59 59) x))) ((_ zero_extend 63) ((_ extract 60 60) x))) ((_ zero_extend 63) ((_ extract 61 61) x))) ((_ zero_extend 63) ((_ extract 62 62) x))) ((_ zero_extend 63) ((_ extract 63 63) x))))

(define-fun linux32_fast ((x (_ BitVec 32))) (_ BitVec 32)
  (let ((pairs (bvsub x (bvand (bvlshr x (_ bv1 32)) (_ bv1431655765 32)))))
    (let ((nibbles (bvadd (bvand pairs (_ bv858993459 32)) (bvand (bvlshr pairs (_ bv2 32)) (_ bv858993459 32)))))
    (let ((byte_counts (bvand (bvadd nibbles (bvlshr nibbles (_ bv4 32))) (_ bv252645135 32))))
    (bvlshr (bvmul byte_counts (_ bv16843009 32)) (_ bv24 32))))))

(define-fun linux64_fast ((x (_ BitVec 64))) (_ BitVec 64)
  (let ((pairs (bvsub x (bvand (bvlshr x (_ bv1 64)) (_ bv6148914691236517205 64)))))
    (let ((nibbles (bvadd (bvand pairs (_ bv3689348814741910323 64)) (bvand (bvlshr pairs (_ bv2 64)) (_ bv3689348814741910323 64)))))
    (let ((byte_counts (bvand (bvadd nibbles (bvlshr nibbles (_ bv4 64))) (_ bv1085102592571150095 64))))
    (bvlshr (bvmul byte_counts (_ bv72340172838076673 64)) (_ bv56 64))))))

(define-fun linux64_split_fast ((x (_ BitVec 64))) (_ BitVec 64)
  ((_ zero_extend 32) (bvadd (linux32_fast ((_ extract 63 32) x)) (linux32_fast ((_ extract 31 0) x)))))

(define-fun linux64_split_slow ((x (_ BitVec 64))) (_ BitVec 64)
  ((_ zero_extend 32) (bvadd (hia32 ((_ extract 63 32) x)) (hia32 ((_ extract 31 0) x)))))

(define-fun wrong32_multiplier ((x (_ BitVec 32))) (_ BitVec 32)
  (let ((pairs (bvsub x (bvand (bvlshr x (_ bv1 32)) (_ bv1431655765 32)))))
    (let ((nibbles (bvadd (bvand pairs (_ bv858993459 32)) (bvand (bvlshr pairs (_ bv2 32)) (_ bv858993459 32)))))
    (let ((byte_counts (bvand (bvadd nibbles (bvlshr nibbles (_ bv4 32))) (_ bv252645135 32))))
    (bvlshr (bvmul byte_counts (_ bv16843008 32)) (_ bv24 32))))))

(declare-fun x32 () (_ BitVec 32))
(declare-fun y32 () (_ BitVec 32))
(declare-fun x64 () (_ BitVec 64))

; All 32-bit inputs, low8 bits counted
(echo "P8_bit_sum")
(push 1)
(assert (not (= (hia8 x32) (bits8 x32))))
(check-sat)
(pop 1)

; Unsigned result cannot exceed8
(echo "P8_result_bound")
(push 1)
(assert (bvugt (hia8 x32) (_ bv8 32)))
(check-sat)
(pop 1)

; All 32-bit inputs, low16 bits counted
(echo "P16_bit_sum")
(push 1)
(assert (not (= (hia16 x32) (bits16 x32))))
(check-sat)
(pop 1)

; Unsigned result cannot exceed16
(echo "P16_result_bound")
(push 1)
(assert (bvugt (hia16 x32) (_ bv16 32)))
(check-sat)
(pop 1)

; All 32-bit inputs, low32 bits counted
(echo "P32_bit_sum")
(push 1)
(assert (not (= (hia32 x32) (bits32 x32))))
(check-sat)
(pop 1)

; Unsigned result cannot exceed32
(echo "P32_result_bound")
(push 1)
(assert (bvugt (hia32 x32) (_ bv32 32)))
(check-sat)
(pop 1)

; All 64-bit inputs, low64 bits counted
(echo "P64_bit_sum")
(push 1)
(assert (not (= (hia64 x64) (bits64 x64))))
(check-sat)
(pop 1)

; Unsigned result cannot exceed64
(echo "P64_result_bound")
(push 1)
(assert (bvugt (hia64 x64) (_ bv64 64)))
(check-sat)
(pop 1)

; Two full u32 inputs with equal low8 bits
(echo "P8_high_bits_independent")
(push 1)
(assert (and (= ((_ extract 7 0) x32) ((_ extract 7 0) y32)) (not (= (hia8 x32) (hia8 y32)))))
(check-sat)
(pop 1)

; Two full u32 inputs with equal low16 bits
(echo "P16_high_bits_independent")
(push 1)
(assert (and (= ((_ extract 15 0) x32) ((_ extract 15 0) y32)) (not (= (hia16 x32) (hia16 y32)))))
(check-sat)
(pop 1)

; All u32 CONFIG_ARCH_HAS_FAST_MULTIPLIER branch
(echo "P32_fast_multiplier")
(push 1)
(assert (not (= (hia32 x32) (linux32_fast x32))))
(check-sat)
(pop 1)

; All u64 LP64 fast-multiplier branch
(echo "P64_fast_multiplier")
(push 1)
(assert (not (= (hia64 x64) (linux64_fast x64))))
(check-sat)
(pop 1)

; All u64 numerical zero-extension of BITS_PER_LONG32 two-fast-halves branch
(echo "P64_split_fast")
(push 1)
(assert (not (= (hia64 x64) (linux64_split_fast x64))))
(check-sat)
(pop 1)

; All u64 numerical zero-extension of BITS_PER_LONG32 two-slow-halves branch
(echo "P64_split_slow")
(push 1)
(assert (not (= (hia64 x64) (linux64_split_slow x64))))
(check-sat)
(pop 1)

; Deliberately mask count8 to0; witness000000ff
(echo "N8_wrong_result_mask")
(push 1)
(assert (and (= x32 (_ bv255 32)) (not (= (bvand (hia8 x32) (_ bv7 32)) (bits8 x32)))))
(check-sat)
(get-value (x32 (hia8 x32) (bvand (hia8 x32) (_ bv7 32)) (bits8 x32)))
(pop 1)

; Deliberately mask count16 to0; witness0000ffff
(echo "N16_wrong_result_mask")
(push 1)
(assert (and (= x32 (_ bv65535 32)) (not (= (bvand (hia16 x32) (_ bv15 32)) (bits16 x32)))))
(check-sat)
(get-value (x32 (hia16 x32) (bvand (hia16 x32) (_ bv15 32)) (bits16 x32)))
(pop 1)

; Deliberately drop high32; witness0000000100000000
(echo "N64_wrong_truncation")
(push 1)
(assert (and (= x64 (_ bv4294967296 64)) (not (= ((_ zero_extend 32) (hia32 ((_ extract 31 0) x64))) (bits64 x64)))))
(check-sat)
(get-value (x64 ((_ zero_extend 32) (hia32 ((_ extract 31 0) x64))) (bits64 x64)))
(pop 1)

; Deliberately change01010101 to01010100; witness80000000
(echo "N32_wrong_multiplier")
(push 1)
(assert (and (= x32 (_ bv2147483648 32)) (not (= (wrong32_multiplier x32) (bits32 x32)))))
(check-sat)
(get-value (x32 (wrong32_multiplier x32) (bits32 x32)))
(pop 1)

(exit)
