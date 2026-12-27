# Actual original UAPI legacy scalar shape audit

Ten real target compiler profiles: x86-64, i386, x32, MIPS O32/N32/N64,
SPARC32/64, Alpha, s390x. Actual arch posix_types source compiled with
-nostdinc, the exact guarded generic timeval fragment respects the
arch override. Every measured width/alignment/signedness/offset is read
from 16-byte constants in the actual target ELF REL. Actual ELF class,
arch and endianness checked; MIPS N32 ABI2 checked. All actual
preprocessor dependency Git blobs and generic fragment match the previous
materialized pinned source tree. No execution or kernel API behavior
claimed. Two complete cold runs match target field bytes and whole
object fingerprints; an intentionally wrong SPARC64 usec width in the
reference lock rejects the actual object. Initial readelf parsing failure
preserved; only parser corrected.

Key verified differences:
- SPARC64 alone of these target profiles overrides legacy timeval to
  sec8/usec4, offset8, sizeof16 (tail4). Other verified LP64 profiles
  (x86-64, MIPS N64, Alpha, s390x) sec8/usec8.
- MIPS N64 daddr width8, all nine other profiles width4.
- Alpha/s390x native inode type width4, LP64 SPARC64/MIPS N64/x86-64
  width8. Native ustat actual config-based saturation remains separately
  evaluated; inode type alone does not establish struct layout.
- x32 pointer/long width4 but kernel_long/ulong and old timeval field
  widths8; MIPS N32 pointer/long/kernel_long/ulong widths4.
- actual SPARC32 legacy timeval sec4/usec4 and daddr4.

This specifically checks source assumptions after the earlier SPARC64
legacy timeval qualification correction; none of the above is a live
system observation. No new HIA exports, no new ABI operation and no
change to previous active roster.
