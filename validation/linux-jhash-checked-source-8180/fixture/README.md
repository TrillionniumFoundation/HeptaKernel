# Checked byte jhash: finite fixture source

This increment binds the unchanged byte-jhash HIA 53404e89, corrected core READY 00c8b5cc, reference header 631a782a and metadata91dbf609 to a frozen C fixture and expected output. It contains source and authored mathematical data, not a native result. The original core ABI/proof remains a historical source snapshot.

## Three comparisons

The future fixture compares the complete u64 HIA return with the original Linux u32 hash after zero extension. Linux receives a separate declared u32 array accessed as bytes, so its prefix reader is aligned even when the HIA view is unaligned. The fixed target is x86-64 little-endian LP64/GNU11.

The second C oracle uses ripple-carry addition, ripple-borrow subtraction, bitwise XOR and a bit-position rotation. Those nine complete inherited helper functions remain unchanged. Its prefix is counted as floor((n-1)/12); tail bits are assembled in ascending order into three words. This differs from the HIA descending-byte tail updates. The complete original Linux body and macros remain in the reference header.

The third comparison is the entire 203,120-byte stdout against the frozen file. Future observers must compare all CASE lines and the final JSON bytes before parsing only the final summary. A summary status embedded in the expectation file is a prediction, not observed execution.

## Planned finite coverage

There are 72 lengths, 8 seeds and 7 byte patterns: 4,032 distinct vectors, with all tail residues and 12/13-byte boundaries. Seeds include the two zero-length witnesses producing exactly0 and UINT32_MAX. All candidate results are compared as u64, including a negative control where equal low32 bits hide a wrong high half.

The backed cases are 24,192 ordinary returns across three layouts and two extents, 35,784 positive short returns, and336 huge-length short returns. Every backed call has its whole8,192-byte capacity compared; total494,075,904 bytes. Maximum normal length is4,095, maximum extent4,112 and the offset13 layout ends at4,125, within the8,192-byte region. Input pages are read-only during candidate calls and have outer guards.

Another48 raw FFI probes use inaccessible backing. They are separately counted outside the legal readbuf domain:24 zero-length probes and24 definitely-short positive probes. They are not original-C comparisons or legal-view tests.

The planned total is60,360 HIA returns,4,040 Linux calls,4,032 bit-oracle checks and8 negative controls. The expected fingerprint is299bdae3f639413c. Eight controls distinguish zero finalization, premature12-byte mixing, incorrect byte-length scaling, missing seed, wrong prefix endianness, missing one-byte final, hidden high return bits and the wrong byte extent unit.

## Evidence boundary

The unchanged authored JavaScript method0040bd6c reconstructed all4,032 expected rows. After a V8 reset, a pure-data recovery invocation reproduced its retained plan/row/stdout identities exactly. A separate source/data checker verified156 assertions, the full15-context C inverse, fixed arrays, geometry, arithmetic bit truths and all tail schedules. Neither check compiled or executed the HIA or C.

The C fixture is not yet compiled. There is no native execution runner or request in this increment. Actual object identity, whole linked text/metadata validation, current host admission and the unique bounded compiler/GCC/native invocation belong to ROOT's later reviewed execution. The existing local compile plan remains source-only during offline. No ref was moved.
