(assert (and (pow2 factor) (distinct a z) (aligned a factor)
  (not (and (bvule factor a) (= (bvurem a factor) z)))))
