# Ordinary typed calc_load_n scalar provider
 
Original Linux `calc_load_n` (pin
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`) calls
`calc_load(load, fixed_power_int(exp, FSHIFT,n), active)`. This ordinary
typed HIA export `native_linux_sched_calc_load_n_scalar_lp64_v1(u64,u64,u64,u32)
-> u64` keeps the exact qualified fixed-power and rounded-product HIA
body bytes from the previous loadavg buffer candidate and uses an actual
typed HIA import of the qualified calc_load scalar. Caller ET_REL has
one R_X86_64_PLT32 relocation to that export. No buffer, global read,
clock, timer or update; the original full u32 count domain is accepted.
 
6,087 cases compare original C O0/O2/O1+UBSan, independent Python model,
original previously qualified native buffer index 3, and two linked typed
native images, including n=0, n=2^32−1 and full u64 arithmetic patterns.
Missing provider rejects link; wrong imported width rejects compile;
same-name changed provider identity rejected and actual mutant semantics
detected. Four compiled changes found. Native objects and linked shared
images byte-identical on cold runs; fixture-only receipt equals full-source
except provenance. Actual scheduler calls/replacements remain zero.
 
```
python3 tests/test_linux_sched_calc_load_n_scalar_lp64_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --original /retained/loadavg
```
