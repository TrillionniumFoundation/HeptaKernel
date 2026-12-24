# Copied parity8 and nth-set-bit scalar values

These two HIA functions consume only integers. Parity8 returns the parity
of the original low byte; FNS returns the zero-based nth set-bit index
of one copied 64-bit word or 64 when absent. No actual bitmap, address,
device, memory state or configuration is read or changed, and no
production path changes.

The exact original parity8 and fns functions at pinned Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` `include/linux/bitops.h`,
plus generic ffs helper, are byte-locked. The parity fold uses the
original 0x6996 value. For FNS, n is the original unsigned-int argument
so it narrows to low 32 bits; clearing only a copied nonzero word
reduces the number of set bits each iteration. Regardless of n, the
loop performs at most 64 clears, and the existing fixed original
bit-scan provider is called only for a nonzero copied remainder.
No original undefined zero ffs invocation. Original postdecrement on
a zero n can wrap a local unsigned variable but this variable is
unused after the loop; the numeric result is the same.

126,656 actual HIA calls agree with independent parity and explicit
sorted set-bit-index models, and actual original C O0/O2 UBSan on
all rows (253,312 original calls). 8,256 parity calls include all
256 low-byte inputs; 118,400 FNS calls include all 65,536 low-16
word values at selected n, all low-byte word/rank combinations,
targeted high-bit/rank and random 64-bit rows. 63,294 absent results;
16,768 cases narrow n from above 32 bits. Actual original fixed
bit-scan object recompiled byte-exact. Gate24 two objects/eight
records/one relocation. Eight actual compiled semantic mutations
(including accepted same-ABI erroneous ffs provider) detected;
three malformed graphs refused without output writes. Exact loaded
native text checked.

Actual raw 888/2,328 with strict conservative 6,784/11,104 <=16,384.
Full actual protected 16 KiB host pthread replayed 126,656 calls,
4 KiB verified caller reserve and two guard faults. This is a scoped
ordinary numerical result; actual kernel deployment remains HOLD.

```sh
python3 -B tests/linux_scalar_parity_fns_values_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```
