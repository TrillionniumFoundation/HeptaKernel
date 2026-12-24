# Explicit copied sample pair and display totals

Two original numeric expression slices are locked together with the
five-element u64 sample type and exact source enum. Both original
public source paths/blobs are verified at the pinned Git tree.
The C fixtures create a local copied sample from explicit arguments
and evaluate only those expressions. No per-CPU or atomic counter
collection, cgroup access, hierarchy, reset, actual operation, display
or logging occurs.

The two totals are deliberately distinct. The original pair result
sums the first two copied counts; the original display-total expression
also includes the fifth count. The two intermediate category counts
are not added to either total. Both results wrap modulo u64. This is
not a rewrite or replacement of either full original state routine.

32,864 original C O0/O2/UBSan, independent wide-sum model and two
cold ordinary native rows agree (65,728 scalar projections, 16,378
pair-wrap cases, 27,223 display-wrap cases and 32,720 differences
between the two totals). Each row also exercises inverted intermediate
category count bits and exactly preserves both outputs. Two compiled
wrong expression mutations change the intended output while leaving
the other intact.

    python tests/test_linux_blk_rwstat_values_v1_native.py --compiler /path/compiler --original /path/upstream --linux-git /path/pinned-linux-repository --build /path/build

No real data collection, cgroup, device, production integration or
kernel source replacement.
