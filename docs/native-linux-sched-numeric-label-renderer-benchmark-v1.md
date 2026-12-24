# Same-host ordinary supplied numeric formatter size/latency tradeoff

Historical V3 and V4 exact native source/object identities were recompiled and matched previous receipts. Both were linked with the same five exact decimal provider objects. A small common user-space C loop invokes each native entry on the same 32 fixed rows per 4/5/6-field profile with output cap 0, 64 or guaranteed-complete capacity. Each cell begins with warmups and alternates V3/V4 and V4/V3 order across paired rounds. Outputs, inputs and output guards checked outside timing; per-round return sums checked. First run 1,024 calls/round and 9 pairs; longer run 4,096 calls/round and 11 pairs. 288 exact output checks per run. No actual kernel state, deployment or scheduling configuration change.

Median paired V4/V3 elapsed ratios (lower is faster):

| fields | cap | 1,024 | 4,096 |
|---|---:|---:|---:|
| 4 | 0 | 0.963 | 1.204 |
| 4 | 64 | 1.139 | 1.065 |
| 4 | 161 | 1.044 | 1.034 |
| 5 | 0 | 1.096 | 1.119 |
| 5 | 64 | 1.112 | 1.059 |
| 5 | 201 | 1.051 | 1.046 |
| 6 | 0 | 1.021 | 1.178 |
| 6 | 64 | 1.035 | 1.065 |
| 6 | 241 | 0.976 | 0.884 |

V4 reduced object size by 17.3%, but its ordinary latency did not improve consistently. Most cells in the longer run were slower; six-field complete output was faster in these same-host samples, while some smaller-capacity results changed across runs. This is an explicit size/latency tradeoff, not a general performance improvement or runtime adoption recommendation. Cloud host workload was not isolated; no statistical guarantee or hardware generalization. Both raw paired receipts are retained.
