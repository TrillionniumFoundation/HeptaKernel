
; UNSAT is an expected result, not an observation.
(echo "gcd:terminal_factor_divides:expect_unsat")
(push 1)
(assert (and (pow2 factor) (distinct a z) (aligned a factor)
  (not (and (bvule factor a) (= (bvurem a factor) z)))))
(check-sat)
(pop 1)
