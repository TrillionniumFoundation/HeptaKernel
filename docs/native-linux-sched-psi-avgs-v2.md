# Ordinary supplied PSI statistics V2: reconcile shared sample provider
 
The prior V1 copied statistics candidate in #439 commit
`816e3057703f773670e13d35d92efb2b8c60dc29` had the same two original
sample arithmetic statements as #434's independently qualified
`native_linux_psi_sample_value_v1`. V2 removes that duplicated arithmetic
from the new caller, directly imports #434's exact canonical provider
from `03779015ac3c25b32fff9053185e8cf9d0fcea23` (source blob
`7a7ef59e8cfe94550aec7a7ac5a3a5882fced637`, object SHA-256
`d77038c051abb2fd66e4acaca2fa094b2e312564d18a22cd76deefc478a3dfaa`).
The provider source and source lock are carried at identical canonical
paths and blobs, and its original receipt is pinned remotely by blob.
The original V1 candidate, source lock, test and receipt are unchanged.
 
Seven direct typed references (sample, 3 calc_load_n, 3 calc_load) and two
transitive typed references to calc_load and div_u64; all dependency
identities checked. Parent guard validates the low-u32 divisor and missed
width before the shared sample call; its low32-zero sentinel cannot enter
the valid recurrence. This is entirely supplied numeric statistics,
not actual PSI/kernel perception or state mutation.
 
The exact V1 4,856-row corpus (4,726 C-defined, 130 refusals), 35 shapes,
and original C O0/O2/O1+UBSan and independent Python checks are run through
both V1 and both V2 linked cold native images. V1 source/object/receipt
identity preserved and V2 exact transcript SHA-256 equals historical
V1 `131f321fa2f565f0f51c766eec62448caf0be4a417d3946702e280c13c017034`.
This is repeated evidence, not 4,856 new unique original cases. Missing
any of four dependencies rejects link, wrong imported width rejects
compile, wrong shared sample identity rejects, both guard-bypass and
same-name mathematical mutations detected. Fixture-only receipt equals
full source except provenance. No actual PSI access or original kernel
replacement.
 
```
python3 tests/test_linux_sched_psi_avgs_lp64_v2_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --psi-original /retained/psi --math-original /retained/math64 \
  --loadavg-original /retained/loadavg
```
