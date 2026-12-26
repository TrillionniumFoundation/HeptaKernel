# Direct HIA supplied BE compat rusage projection

One new raw-big-endian value API; the previous opposite-endian function
and canonical endian chain remain unchanged. The author specializes the
first exact existing projection's source by selecting bytes 4..7 of each
8-byte BE signed-long bit pattern, rather than LE bytes 0..3. This avoids
host staging and endian round trips in the new direct HIA implementation.
Both input/output exact lengths are checked before any write.

Two separate cold native x86-64 HIA objects and providers are byte-identical.
Every complete 144->72 result is compared against the independent existing
#438 checked-endian + generic compat projection chain, and the real SPARC64
BE original C O0/O2 and expected-byte negative. All 446 supplied bit patterns
per provider, 12 actual direct invalid-size guards, and three independently
compiled wrong-half/last-byte/stride mutants. Original C and corpus receipts
exactly match the previous independent BE reuse receipt. Both outer passes'
receipts are byte-identical. No live API, task, resource observation, user
memory or permission operation; physical SPARC target HIA remains HOLD.
Current census 123 independently qualified, 122 jointly linked; the new
direct object is not yet part of v18.
