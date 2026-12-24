# Balanced ordinary numeric label lookup candidate and measured tradeoff

V5 shared supplied-value renderer replaces V4's linear nine-label identity dispatch with bounded binary comparisons and a final exact chunk/NUL test. V3 summary caller binds this candidate, without modifying historical V1/V2 or default selection. Ordinary values and exact static labels only; no actual kernel state or production.

Actual same-compiler objects: V4 and V5 both 12,616 bytes vs historical V3 15,264. V5 source 10,031 bytes vs V4 9,833. All 2,078 pinned C/native/model comparisons re-run with identical historical transcript; 267 literal +12 raw no-write controls, two real missing links, compiled wrong sum/width/literal/profile-map controls plus new wrong binary split mutation rejected before output. Eight fixed object identities and two identical cold builds and links.

Three-way same-host benchmark with all six execution orders repeated twice, 4,096 calls/variant/round, same 32 supplied rows per profile and three capacities, identical five provider objects, 288 output checks across variants. Raw per-round results preserved. Median ratios:

| fields | cap | V5 / historical V3 | V5 / V4 |
|---|---:|---:|---:|
| 4 | 0 | 1.125 | 0.987 |
| 4 | 64 | 1.057 | 0.926 |
| 4 | 161 | 0.963 | 0.967 |
| 5 | 0 | 1.216 | 1.074 |
| 5 | 64 | 1.044 | 1.064 |
| 5 | 201 | 1.134 | 1.055 |
| 6 | 0 | 1.062 | 0.951 |
| 6 | 64 | 1.052 | 0.989 |
| 6 | 241 | 1.024 | 1.026 |

Lower is faster. The binary decision candidate is sometimes faster than V4 and sometimes slower, without stable overall throughput improvement. The same object size and exact semantics alone do not justify promotion. Preserve all candidates and negative performance evidence; no runtime selection, no original kernel replacement or deployment.
