# Shared accessor convergence: copied-value host cost comparison

This is a negative scoped performance result, not production or kernel
acceptance. The exact shared-mean #101 and canonical-accessor #102
ordinary caller images, exact common mean/division/accessor identities,
and identical C harness were rebuilt in two separate host processes.
The input fixture contains 2,048 copied-value rows per adapter.
Preflight verifies each old and new output against an independent
numeric model, plus input immutability, output canaries and invalid
shape no-write. No actual device, counter, scheduler or state is
accessed. Compiler and link identities and all timing rows are retained.

Each process warms each variant once, then runs four counterbalanced
groups ABBA/BAAB (16 timed rounds). Each round makes 65,536 actual
ordinary host entry calls, and every timed round has identical output
checksum a2564243566c7465. One x86-64 host, no CPU pin, no production
conditions, and only two same-host processes mean these timings do
not establish kernel throughput or a confidence interval.

Results:

- Process 1 old/new medians: 2,597.75 / 3,415.69 ns per entry;
  new/old median ratio 1.315, paired group ratios 1.230–1.571.
- Process 2 old/new medians: 2,348.39 / 4,099.29 ns per entry;
  new/old median ratio 1.746, paired group ratios 1.264–2.098.

All eight counterbalanced group ratios are above 1. The shared
canonical accessor variant did not improve this host workload and
cost regression was observed, with considerable variation in magnitude.
No performance acceptance is asserted. The old and new semantic
receipts remain intact; no kernel replacement/adoption is made.

    python tests/test_linux_blk_stat_access_host_cost_v1.py --compiler /path/compiler --build /path/build --div-provider /path/linux_div_u64_scalar_v1.hepta --unaligned-provider /path/linux_unaligned_fixed_v1.hepta

Raw terminal CSV and both per-process timing receipts are retained.
