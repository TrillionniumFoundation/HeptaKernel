# Copied end-of-range interval observations

This isolated ordinary HIA candidate accepts three supplied scalar
numbers, an unsigned 64-bit start and extent and unsigned 32-bit byte
count. The exact pinned original interval branch and supporting typedef,
errno and copied getter/macros are extracted into a C fixture. The
fixture's minimal local structures are constructed from these explicit
values, and the original diagnostic macro is replaced by a passive
branch counter only. No log message is emitted and no real device or
live kernel check is invoked or replaced.

The ordinary scalar return records the low 32 bits of the original
signed status and the upper 32-bit count of the observed diagnostic
branch. Zero whole sectors bypass the range condition, including at
maximum representable start. Positive sector counts use the original
ordered comparison and only subtract after confirming count <= extent;
this avoids underflow and adding an overflowing end. Error return is
the original -EIO; zero extent skips the diagnostic branch. The
separate Python model uses an arbitrary-width sum, not the HIA/C
subtraction expression.

40,130 original C O0/O2/UBSan, independent model and two cold native
comparisons passed, including 7,594 mathematical ends above u64,
3,133 exact endpoints, 3,201 crossing endpoints, 292 empty sectors,
4,890 counts beyond the entire extent, 483 errors with no observed
diagnostic and 27,898 with the passive marker. Five compiled wrong
semantic variants were detected. The scalar ABI uses only typed
u64/u64/u32 arguments; no arbitrary wider input is claimed.

    python tests/test_linux_blk_eod_values_v1_native.py --compiler /path/compiler --original /path/upstream --build /path/build

The live kernel block check, real diagnostic behavior, all I/O and
production integration remain untouched. This is not a kernel
security acceptance result.
