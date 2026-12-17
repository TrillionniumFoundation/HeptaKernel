(define-fun pow2 ((r (_ BitVec 64))) Bool
  (and (distinct r z) (= (bvand r (bvsub r one)) z)))
