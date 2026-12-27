# SPARC64 BE supplied compat rusage byte projection reuse

No new HIA exports. Exact existing x86-64 HIA rusage projection object and
#438 exact checked endian provider are linked into two cold standalone
providers. The host stages buffers only: 18 actual checked BE64-to-LE64
reads, existing 144-to-72 value projection, actual LE32 reads and BE32
writes. No reimplementation of the numerical narrowing in the adapter.
The existing checked 64-bit path disambiguates legitimate 2^63.

The original Linux SPARC compatibility header imports generic signed
compat_long_t, and real SPARC64 BE C compiles the original
put_compat_rusage field assignment body cut at the external copy boundary.
A local byte observation replaces external copy. Actual target widths,
nested timeval and all 18 numeric field offsets verified. 446 supplied
records per provider, edge cases and random bit patterns, 18 fail-closed
length/guard checks, actual wrong-endian composition differs. Original C
O0/O2 pass and intentional expected-byte negative returns 2. Two full
independent cold executions yield identical receipts.

This is supplied copied numerical fields, no actual resource usage
observation, task lookup, identity, user pointer, permission or API
operation; no physical SPARC HIA execution or default integration.
