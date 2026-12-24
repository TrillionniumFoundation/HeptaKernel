# Reusable explicit copied byte-to-sector and endpoint arithmetic

Two ordinary typed scalar exports factor an identical original
numeric unit projection from the previously verified copied BIO/
request helpers. The provider takes only a u32 byte number (and
optionally a u64 start-sector number) and has no actual request,
operation flags, queue, permissions, memory or device state.
Four complete pinned original source paths and blobs, original
unit macros and copied request size getter are exact.

The unit is floor(bytes/512) as u32. The endpoint adds that value
to explicit u64 sector modulo 2^64. All five original numeric
observations (bvec iterator sectors/end, copied bio sectors/end,
copied request sectors) are evaluated from minimal entirely local
copied C fields. 94,336 rows compare original C O0/O2/UBSan (471,680
original scalar observations per profile), independent integer
division/model and two byte-identical cold native builds.
All low nine bits over selected sector boundaries, full-width
random values, 94,151 remainder rows and 21,166 u64 endpoint wraps
are included. Actual compiled incorrect unit and endpoint mutations
are detected; changing endpoint subtraction does not affect the
standalone unit.

    python tests/test_linux_blk_sector_scalar_v1_native.py --compiler /path/compiler --original /path/upstream --linux-git /path/pinned-linux-repository --build /path/build

No actual BIO/REQ, control or device operation; no production integration.
