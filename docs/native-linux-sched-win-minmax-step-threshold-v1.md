# Exact finite sample-gap threshold in a copied monotone window

For supplied strictly monotone integer sample values (increasing for
min or decreasing for max), consider only mathematical nonaliased
histories with integer elapsed gaps in 1..D. This extends the earlier
fixed-window uniform and {1,2} gap tests to all windows W=1..16 and
D=1..min(W,3).

At each supplied sample the three stored sample ages are a >= b >= c.
Strictly worse samples do not replace by better-value tests; all
changes are then deterministic age transitions as coded in the
independent abstraction. From (0,0,0) enumerate all reachable age
triples under the allowed gaps. The set is finite: 0 <= c <= b <= a <= W.
For each such reachable triple, mark the sample at that step and
propagate all possibilities for each subsequent elapsed time up to W.
For a marked sample still in the exact window, its difference from the
retained first sample is elapsed minus first age. The actual oldest
sample in the exact window is one of those possible marks: maximizing
over marked state/time bounds all such histories. The witness achieves
that maximum with a sample exactly W units old, so it is tight.

Results throughout the finite grid of 45 window/gap profiles:

* D=1: floor((W-1)/2).
* D=2: W-1.
* D=3: W (for W>=3).

Thus three-unit gaps already permit the full-window lag rather than a
half-window lag for this finite domain. All integer ages and both
monotone directions were tested against the original complete C/HIA
ordinary value transition, including supplied wrap-near timestamps.
34,184 exact reachable edge rows and 1,908 actual serial witness rows
agree across original C O0/O2/UBSan and both independent native builds.
The historical source/object identities remain unchanged.

These are complete finite-domain bounds, not a general theorem for
larger W or arbitrary sample timing. They do not assert value-error
bounds on arbitrary magnitudes, nor an upstream KUnit or a real
scheduler/timer test. No changes to production or original C/HIA code.
