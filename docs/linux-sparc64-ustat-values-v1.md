# SPARC64 BE supplied ustat projection

Two new value-only native and compat layouts. Input is the existing
normalized little-endian two supplied u64 values (no actual filesystem
lookup). Output is actual SPARC64 big-endian 32-byte native or 20-byte
compat value record. Same existing upstream projection author specialized
by profile, no separate arithmetic. Header consumer uses actual pinned
SPARC64 UAPI posix_types.h and its generic dependency under original
target compiler -nostdinc. This proves daddr_t is four bytes here
(the SPARC32 branch differs) and exact native/compat field offsets.
Six actual prior Kconfig profiles (three initial/cold pairs) prove
64BIT and the 32-bit native inode saturation config disabled.

Real SPARC64 BE original C O0/O2/expected-byte negative, same original
copied projection body to external copy boundary, independent exact old
LE value providers and independent model. 712 records per provider,
24 no-write guards and 3 actual compiled mutants. SPARC64 compat
truncates rather than s390x native saturation; 296 real old s390 output
differences observed under the same supplied values. Both complete
independent cold receipts equal. No physical SPARC HIA, real device,
filesystem, identity or API access. 135 independently qualified, 129
joint, historical full79; new two exports not yet included in v19.
