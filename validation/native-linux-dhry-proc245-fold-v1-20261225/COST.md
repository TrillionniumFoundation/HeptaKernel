# Fixed CPU checked ordinary scalar cost

Two fresh CPU8 runs each perform 18,746,496 timed calls, covering all original 14,481 value rows in three strata. The original C O0/O2 wrap and unsigned-char profiles are checked over the full original domain, UBSan only over the exact prior defined rows; O2 wrap timed. Every return is checked, and pre/post batch checks stay outside timing.

Proc2 fold/old paired median elapsed 0.947 and 0.952, with multiple adverse pairs. The untouched Proc4 and Proc5 controls have medians 0.960/0.981 and 0.983/1.010 with also mixed pairs. Therefore no robust performance improvement is established for this local fold, despite the proven modular identity and lower stack. Fold/C elapsed Proc2 4.64/3.67, Proc4 2.85/2.81, Proc5 1.11/0.976; the latter unchanged constant control has near-parity noisy cost, not evidence of a new improvement. Original C defined-domain and strict failure remain intact; no production selection or actual system/global use.
