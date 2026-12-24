# Native immutable NUMA minimum-ratio proposals

An independent pure numeric candidate for original Linux 7.3.4
`setup_min_unmapped_ratio` and `setup_min_slab_ratio`, locked
to commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
No live NUMA topology, node, zone or sysctl state is read or
written, no reclaim action is taken and no production provider
changes. Original C executes both full source functions,
including reset and exact original zone/node iterator, solely
on private copied arrays. Four source enum configurations
(2/3/5/6 zone types) exercise the original code under the
same 64-bit integer fixture model; HIGHMEM enum variants do
not claim actual x86-64 kernel configuration.

The original per-zone contribution is
`(zone_managed_pages(zone) * sysctl_ratio) / 100`:
a u64 product wrapping **before** unsigned division. Per-node
values sum those individually truncated contributions, not
a global product or global quotient. The actual original
sysctl table admits ratios 0..100.

The separate scalar provider takes (managed u64, ratio u64)
and returns the exact original contribution, UINT64_MAX for
ratio>100. Its division uses a constant reciprocal
m=floor(2^64/100)=184467440737095516, with 32-bit high/low
parts 42949672 and 4123168604. Reconstruct the high 64 bits
of x*m from four 32x32 products. For any u64 x,
floor(x*m/2^64) is the true quotient or one smaller, since
0<=x/100−x*m/2^64<1 for x>0. Its remainder is in [0,199];
one correction when remainder>=100 yields exact division.
No float or approximate answer is used.

The separate typed readbuf route header holds six little-endian
u64 words: mode (0 unmapped target total, 1 slab target total,
2 validity), type count 2/3/5/6, node count 1..16, target node
index, unmapped ratio, slab ratio. Exactly node_count*types u64
copied managed-page values follow. Bounds and ratios validated
before row access; invalid shape or domain returns UINT64_MAX.
The requested node total depends only on that node's copied
row; the typed consumer sums its separate native provider
contributions. Other nodes cannot change that selected value.
Original C executes all copied nodes and both functions and
resets private totals independently.

Reproduce:
```sh
python3 -I -S -B tests/linux_numa_ratio_proposal_v1_run.py \
  --core-compiler "$QUALIFIED_CORE" --compiler-dir "$QUALIFIED_DISJOINT_DIR" \
  --upstream-dir "$ORIGINAL_LINUX_FILES" --output "$NEW_ABSOLUTE_OUTPUT"
```

[Actual evidence](evidence/native-linux-numa-ratio-proposal-v1.json):
three complete original source blobs, eight exact new excerpts
and inherited exact original iterator/accessor excerpts.
21,309 native scalar calls match 21,306 actual original C
calls per each of four UBSan profiles plus three adapter
refusals. The actual native typed gate24 admits two objects,
three ABI records, one relocation. 10,469 typed route calls
match 10,440 actual original defined C calls (2598/2553/2700/2589)
plus 29 adapter refusals. Nine compiled admitted semantic mutant
graphs detected; three malformed graphs refused with untouched
output. Fourteen actual read-only/inaccessible guard probes
passed. Independent actual protected 16KiB host pthreads
replayed all 21,309 scalar and all 10,469 typed cases with
verified 4KiB caller reserve and two guard faults each.

Scalar raw1896/conservative9808 passes the unchanged 16KiB
bound. Linked raw4232/conservative16816 fails by 432 bytes
and remains **HOLD** for real caller/deployment. No real NUMA,
kernel/IRQ or production integration has been qualified.
