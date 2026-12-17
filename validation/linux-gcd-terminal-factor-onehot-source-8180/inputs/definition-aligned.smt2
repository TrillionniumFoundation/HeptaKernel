(define-fun aligned ((v (_ BitVec 64)) (r (_ BitVec 64))) Bool
  (= (bvand v (bvsub r one)) z))
