# Closed-form strict monotone uniform-step window lag

For the original ordinary copied min/max math, supply one strictly
worsening u32 data value per integer unit of hypothetical elapsed time.
Use normal initial sample and W>=2. There can be at most M+1 samples,
M=2^32-1, because data values are strictly ordered u32. Let H in [0,M]
be the elapsed prefix horizon. Raw absolute timestamp words may wrap,
but elapsed ages cannot alias in this domain. Define q=floor(W/4)
and h=floor(W/2). 

The first three retained times start equal to zero. At q+1 the quarter
branch places second and third there; at h+1 the half branch places the
third at h+1. Because W>=2, 0<q+1<h+1<=W. This gives the distinct
triple (0,q+1,h+1). First slide occurs at W+1 when that time is
within the horizon. Since middle and third are still younger than W,
one slide gives (q+1,h+1,W+1), again distinct. With distinct timestamps
and strictly worsening values, only a subsequent first-age expiry can
change the state, and that expiry also requires just one slide.

The three initial gaps are:
  g1=q+1, g2=h-q, g3=W-h.
They sum to W+1 and are positive. After each slide the new gap from
the former last sample C to A+W+1 equals W+1-(C-A), i.e. the old first
gap because the three-gap period is W+1. Thus gaps recur in the cycle
g1,g2,g3. This conclusion also holds on any prefix terminating before
the next representable slide.

For exact window history, oldest time at n is max(0,n-W).
Immediately after a slide the estimate-to-oldest time difference is
the corresponding gap minus 1; until the next slide it decreases by 1
per sample. Initially the difference is zero. Hence the universal upper
bound is max(g1,g2,g3)-1 = ceil(W/2)-1 = floor((W-1)/2).
The *tight finite prefix bound* is more precise:
```
max(0,
    q         if W+1   <= H,
    h-q-1     if W+q+2 <= H,
    W-h-1     if W+h+2 <= H)
```
All terms actually reachable within H are attained at those first
three slides; later slides repeat them. A valid witness uses increasing
values t, or decreasing M-t, at supplied mathematical times 0..H.
This is a proof over the integer recurrence, not an actual run containing
billions of samples.

The horizon limit matters: for W=2,863,311,529, the third slide is
exactly at M and the unrestricted upper bound is attained. For
W=2,863,311,530 it is at M+2, outside the supplied strict-u32 sequence:
the attained bound is 715,827,882 instead of 1,431,655,764. For W=M
there is no representable first slide, so the tight lag is zero.
Do not claim the unrestricted upper bound is tight in every u32 profile.
W=1 is handled separately in the existing finite proof.

Actual original C O0/O2/UBSan and two cold unchanged native builds
agree on 2,440 analytic milestone and pre-milestone transitions,
including large u32 horizon cutoffs, and 17,136 fully serial prefix
steps evaluating the running maximum at every horizon for W=2..64.
All raw words are supplied; no actual clock/timer, scheduler or
kernel state is observed, and no original code or production route
is changed. 
