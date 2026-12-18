# Byte-oriented Linux jhash: source checkpoint

This packet adds one checked byte-length interface, `native_linux_jhash_checked`, for the fixed Linux7595a62d implementation on x86-64 little-endian. It is **SOURCE_ONLY**: zero new compiler, GCC, native or guest executions, and no branch/ref changes by the author.

The source requires a valid immutable readbuf of at least length bytes. A positive short view returns2^32 without data loads; success is the zero-extended u32 hash. Empty input returns wrap32(0xdeadbeef+seed) before even querying the view. Prefix groups use the original >12 rule, and the1–12 byte tail follows the original descending fallthrough read/add order before one finalization.

The complete source statistics are4 functions,20 blocks,137 typed operations,17 private calls,0 imports. Expected metadata is352 bytes: one export, params[6,3,3], result1, effects10, symbol2, call-sites0, contract1. No emitted object is claimed.

The standalone GNU11 reference retains the complete original jhash function and actual Linux get_unaligned/memcpy macros. Twelve complete pinned upstream files and the unchanged earlier jhash2 reference are preserved. The original C's endianness dependency is explicit, and future fixtures will use an aligned independent copy for original C while exercising HIA view alignment separately.

The core evidence includes whole source/context reversibility, complete C fragment reconstruction, current full494-file src inventory, an authored source-data method/result and a semantic argument. The first authored checker attempt had an absolute-end parsing bug; its full method/error and exact one-context correction remain in history. The final unchanged HIA passed69 source-data checks. Those checks do not constitute independent or executable qualification.

The existing jhash2 and fixed-word helpers remain separate components with their original results. Fixture/native work for this byte component is pending. ROOT alone publishes this packet or authorizes any later subject execution.

## Metadata review correction

The canonical format is a32-byte header and a320-byte record: five u64 scalar fields, sixteen u64 parameter slots, a128-byte name and three u64 symbol/calls/contract fields. The name starts at200 and the final three fields at328. An earlier author prediction and checker used192; both are preserved in history. The corrected checker rejects those old bytes and accepts the independently reconstructed prediction. Its source-count/check-name summary is unchanged, so the new execution record binds the corrected method and metadata explicitly. Fourteen duplicated provenance labels now use actual Linux repository-relative paths. HIA and reference C remain unchanged; no executable qualification is claimed.
