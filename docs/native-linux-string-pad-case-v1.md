# Ordinary linked Linux padding and inline string helper profiles

Four native HIA exports cover the pinned generic `memcpy_and_pad` in
lib/string_helpers.c and three original inline helpers in
include/linux/string_helpers.h.

* `native_linux_memcpy_and_pad_v1(mutbuf,readbuf,count:u64,pad:u64)` uses
  the mutable view's length as the original dest_len argument (at most
  65536). It copies min(dest_len,count) bytes, then fills any remaining
  destination bytes with the low pad byte. Count is not constrained by
  destination length; even SIZE_MAX is legal when the actual copied range
  is available. Source capture needs only min(dest_len,count) bytes.
  The view can be a caller-selected subrange of a larger destination.
  Destination length zero and zero copied bytes preserve the original
  no-access behavior. The two mutable subviews used for copy and padding
  are separately borrowed/ended. Success is 0, the adapter's status for
  original void return.
* `native_linux_string_upper_v1(mutbuf,readbuf)` and lower convert the
  original NUL-terminated prefix including the NUL using exact Linux ctype
  byte semantics. The source must terminate within 65536 bytes, destination
  must hold the inclusive prefix and all later bytes remain untouched.
  Success is 0 for the original void function.
* `native_linux_string_is_terminated_v1(readbuf,raw_length:u64)` uses
  the original int argument's low32 projection. Nonnegative lengths <=65536
  must fit the capture. It returns normalized 1 if a NUL occurs in the
  specified range, else 0. Negative or malformed lengths are refused.

The checked adapter invalid status 0x8000000000000000 is returned before
mutation or dereference on malformed capture. Mutable output and source
views must be disjoint; original overlapping or in-place case helper
usage is outside this adapter profile.

Actual native caller imports six already qualified symbols from four
pinned native providers (memcpy, memset, strlen, toupper, tolower, memchr).
ABI and six PLT32 targets are checked; ordinary symbolic static linking
leaves zero relocation, external dependency or undefined import.
Missing any required provider rejects linking. Separate compiled wrong
memset and memchr providers, with unchanged caller bytes, respectively
produce wrong padding and wrong termination result; the unchanged original
C and independent byte model detect them.

Exact original function and inline definitions are extracted from the
retained pinned files, plus original memcpy, memset, memchr and actual
ctype header/table. Three O0/O2 signed/unsigned char C builds are
compared against the HIA result and independent model. All ordered byte
pairs per case-copy helper, full padding width/count combinations, large
and randomized buffers, cap, source no-access, malformed unchanged
destination, canaries and read-only guards are tested.

```sh
python3 -B tests/linux_string_pad_case_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-pad-case.json
```

Production kernel call sites, in-place case conversion, architecture
overrides, FORTIFY, performance and complete Linux acceptance remain HOLD.
