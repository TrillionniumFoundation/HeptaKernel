# Exact supplied loadavg display rounding and unsigned offset wrap

For ordinary supplied LP64 unsigned fixed-point input v, the pinned original `loadavg_proc_show` numeric arithmetic adds Q/200=10 at Q=2048 before computing `LOAD_INT` and `LOAD_FRAC`. In the nonwrap offset domain 0<=v<=2^64-1-10, the final integer number of hundredths shown is exactly
`C(v)=floor(100(v+10)/2048)=floor((100v+1000)/2048)`.
Nearest-half-up mathematical hundredths would instead be `R(v)=floor((100v+1024)/2048)`. Their difference is not silently corrected: the original C expression is intentionally retained.

Write v=Qk+r with 0<=r<Q. C differs from R by negative one precisely when the remainder (100r mod Q) lies in [1024,1048). Since gcd(100,2048)=4, six remainder values in that interval are reachable and each has four residues, giving exactly 24 of 2,048 distinct fixed-point residue classes; four are exact mathematical half ties. Everywhere else C=R. The largest absolute difference between shown hundredths and the exact real hundredths 100v/Q is 1044/2048 hundredths (about 0.00509765625 in displayed load units). The exact residue list and maximum are independently enumerated with integers, without floating tolerance.

At the ten largest unsigned inputs the original offset wraps, unlike unbounded mathematical rounding; the resulting field pairs are all zero. The original threshold input 2^64-1-10 itself does not wrap.

2,059 comparison rows cover every residue concurrently under three different whole parts and all eleven offset-boundary cases. All three original copied C field variants, independent integer rounding reference and dual cold native field→existing shared decimal renderer agree. Five immutable provider source/object identities are verified. The C proof concerns original numeric fields; the actual ordinary decimal bytes are independently compared with the supplied formatting reference, not the complete kernel seq_printf. The user-supplied inputs are not actual system load; no proc, process or state is read or modified.

Replay `tests/test_linux_sched_loadavg_render_rounding_v1_native.py --compiler <pin> --build <empty-dir> --decimal-root <exact-provider> --original <pinned-loadavg-source>`.
