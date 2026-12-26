# Evaluated Kbuild include union, revision 3

This offline projection joins the five earlier actual evidence packages and
preserves their original bytes. The reconstructed actual inventory now covers
45 tested configurations, 15 Kbuild ARCH requests, 14 physical architecture
directories, 76,845 actual include memberships, 1,882 distinct parsed files,
and 1,684 common files. Of the original 1,942 lexical candidate paths, 61
have not been observed in this **bounded** actual union; this does not prove
that those paths cannot be included in other configurations. The recovered
`arch/arm/Kconfig-nommu` remains the one actually parsed include outside the
old lexical name selection. SPARC64 is counted as one physical SPARC source
directory, not an invented separate source tree.

```sh
python3 validation/linux-kconfig-evaluated-inventory-r3-20261224/replay.py
```

The joined exact membership and union tables reconstruct byte-for-byte from
the immutable saved configuration artifacts. No full Linux source/ABI/driver
behavior or HIA implementation is claimed. Completeness flags remain false;
the historical lexical and earlier evaluated checkpoints are unchanged.
