# Synthetic copied big-endian word checksum, typed ordinary accessor

This candidate only sums up to 127 big-endian synthetic copied u32
words with modulo-u32 arithmetic. It does not read, write, validate
or repair any real disk or partition metadata. The original locked
checksum fixture and historical independent candidate are unchanged.
The exact regular #438 unaligned BE32 getter replaces only the local
word decoding loop. The input's full shape is verified before any word
read: 8-byte copied count, count <=127, extent exactly 8+4*count,
so provider length <=516 and every offset has four available bytes.
Zero count and all refused extents bypass the getter.

Two ordinary ELF objects compile byte-identically across two cold sets
and link in opposite order with one actual PLT32 relocation. The
12,928 historical synthetic rows (819,102 actual word reads per linked
corpus) match pinned C O0/O2/UBSan, independent Python, exact previous
object, and both linked variants, retaining the historical transcript.
The receipt locks the exact #438 external source, object and blob.
A real missing-provider link failure, a compiled wrong-endian
same-symbol provider, invalid extent and zero-count bypass, typed
mismatch and 82+6+254 no-write refusal checks are included.

    python tests/test_linux_blk_amiga_checksum_direct_v1_native.py --compiler /path/compiler --original /path/upstream --build /path/build --unaligned-provider /path/linux_unaligned_fixed_v1.hepta

No real metadata, production integration or kernel-function replacement.
