# Analytic monotone upper lag bound without timestamp alias

This is an induction proof for the *copied* original running min/max
math, independent of any real time or system state. Assume:

1. Integer window W in [2, 2^32-1].
2. Supplied values strictly increase for min, strictly decrease for max.
3. Each positive supplied elapsed gap d is 1 or 2, and all stored
   elapsed age calculations represent their mathematical nonaliased ages
   in u32 at every transition. Raw absolute words may wrap.
4. Normal copied initialization from the first supplied sample.

Let a >= b >= c denote the three ages after a transition, where the first
sample is the reported extremum. We prove c <= W-2 and 0 <= c <= b <= a <= W.

Base: initialization has a=b=c=0; all conditions hold.

Inductive step: before applying the next transition all three ages
increase by d. The oldest stored age can temporarily exceed W; however,
the third increases to at most (W-2)+2=W. Hence the original third-age
reset condition (strict > W) is false. Monotone strict worsening also
rules out a better-or-equal-value reset or a better second/third update.
The original age subwindow function is therefore the only transition.

* If first age exceeds W, one or two slides leave past samples within
  the window and insert the current sample as third, making c=0. The
  former third is still within W; at most two slides are needed.
* A quarter- or half-window update also makes c=0 and maintains order.
* If none of those branches fires and a=b, then a<=floor(W/4), so
  c<=a<=W-2.
* Otherwise, if b=c<a, then a<=floor(W/2), so c<=a-1<=W-2.
* Otherwise the integer ages are strictly ordered, thus c<=a-2<=W-2.

All cases preserve the invariant. Furthermore the first sample in each
noninitial strictly worse transition is a *previous* supplied sample:
neither reset occurs, and even two slides retain the former third. Thus
a>=1. The oldest exact in-window sample is at age A with a<=A<=W, so
0<=A-a<=W-1. The init lag is 0. This proves the upper bound for all
declared W, not just a finite grid. It does not prove universal tightness,
nor apply when an elapsed age aliases, or samples are not strict
monotone. For W=1 use a separate finite proof; it is outside this theorem.

The original C/native executable obligations are finite supporting
checks, not the proof itself: all ordered triples with c<=W-2 at
W=2..16, and directed combinations near quarter/half/full boundaries
for 19 larger W up through u32 maximum. These states form a validating
superset of reachable triples. 19,120 small-domain plus 60,676 wide
boundary comparisons cover all six proof branches, against original
C O0/O2/UBSan and both independently built unchanged HIA images. 518
mathematical age/delta cases were excluded because age+d exceeds u32;
those are not ABI rejections, and this theorem deliberately does not
replace original modular arithmetic. The separate epoch-alias proof
explains why that domain limitation is essential.

No actual timer, clock, process, or scheduler is accessed. No original
source replacement or production route change occurred.
