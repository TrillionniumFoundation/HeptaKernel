# Paired ordinary supplied pair value comparison

Two independently compiled runs on the same cloud host compared the already qualified per-byte V1 and grouped V2 using exact object hashes, one identical C function-pointer loop, matched checksums and counterbalanced AB/BA order over 26 fixed profiles. There are eight paired rounds per profile per run and 2,645,344 real candidate calls in each run, including warm checks.
 
Observed V1/V2 median runtime ratios (larger favors V2):
- <64 bits: 0.856 / 0.817, only 2/10 and 3/10 profiles faster.
- 64..129 bits: 2.539 / 2.719, all ten profiles faster in both runs.
- >=1024 bits: 3.887 / 3.871, all six profiles faster in both runs.
- Aggregate median: 2.067 / 2.416, 18/26 and 19/26 faster.
 
These are measured isolated user-mode C-call timings, not a kernel or system-performance claim. The grid supports V2 for the measured larger supplied shapes, and leaves V1 preferable for many short supplied shapes; no universal promotion, actual bitmap integration, or production change. The earlier correctness receipts remain unchanged.
