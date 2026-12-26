# SPARC32 copied time value adapter: actual padded internal stride

Eight new distinct raw BE value layouts, modern/old wire get and put,
single and pair records. Real original SPARC32 target compiler measured
long4, long-long alignment8, timespec64 size16/alignment8 with nsec
offset8, and itimerspec64 size32/second record at16. This differs from
previous i386 internal 12/24 layout. The author specializes original
exact ILP32 field transforms to actual SPARC32 internal stride while
retaining pure supplied named value behavior.

Important: HIA returns a canonical padded internal record (four tail
bytes zero per record), not raw original C uninitialized padding.
Actual C reference initializes destination to sentinel and compares only
named value fields; separate actual O0/O2 observations show this pinned
compiler leaves those sentinel padding bytes unchanged. No assertion of
original byte-for-byte padding equality or arbitrary compiler padding
behavior. HIA put ignores supplied input padding. Exact original target
posix header included under -nostdinc, original helper value bodies
unchanged except local copied buffers and explicit address/stride
observation. No actual clock/timer or kernel API action.

1264 records per provider; actual SPARC32 ELF32 BE C O0/O2 and negative,
exact prior compact ILP32 HIA numeric oracle (host explicitly stages
only named bytes of compact records), model and two actual cold direct
providers. 128 input padding pairs, 96 no-write invalid-size guards;
three actual compiled mutants (canonical pad, second-record stride,
signed widening). Two independently repeated final receipts identical.
No physical SPARC32 HIA qualification. Current 144 independent value
contracts (this scope's named value + explicit canonical adapter padding),
135 corrected active joint; full dynamic79 historical; complete current
full replay HOLD.
