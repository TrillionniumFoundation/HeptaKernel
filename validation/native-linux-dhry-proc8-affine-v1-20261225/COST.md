# Matched fixed-affinity anonymous array cost

Two fresh CPU8 runs each time 350,208 calls on all 1,216 original copied numeric arrays. Original C O0/O2 signed-wrap profiles check all rows; strict UBSan checks exactly 1,197 defined originals. Each timed batch obtains independent arrays with both canaries, calls the same selected entry, and checks the complete 10,200-byte output and poison afterwards. Both entry-only phase and whole reset/call/check timing are reported; identical corpus and count.

Affine/old median entry phase 0.954 and 0.942; whole phase 1.026 and 0.970. Several corresponding pairs are adverse, including a 2.902 entry ratio; no reliable speed improvement claimed. Relative to original wrap C, entry remains 8.049/7.465 times slower and whole 1.191/1.042. The mathematical index reduction and strictly smaller stack hold independently, but cost is mixed and C performance remains HOLD. No production selection, actual system, real state, memory allocator or kernel.
