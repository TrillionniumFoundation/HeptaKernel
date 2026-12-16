# Exact RLIMIT_DATA object: static machine relation

This record retains the first independently reviewed static machine analysis of
the original, unchanged `native_linux_check_data_rlimit` object. The two input
build receipts come from source-bound CI run 49768807958 at commit
02d1a95be64c073e35f6e73255a45d631ce03499 and a separate local compile using the
restored, hash-locked scalar compiler. The original object is 1,712 bytes,
SHA256 `5b9937ad57aa999d222c16eaa8e17d08c7c95c61824e4fe8843551bb11d67539`.

The actual Python analysis returned PASS. Its finite decoder and symbolic
interpreter cover all 602 text bytes and 104 instructions, including the public
SysV wrapper and private implementation. With unsigned 64-bit operations,
`F = rlim < UINT64_MAX` and
`G = (((new-start)+(end_data-start_data)) mod 2^64) > rlim`, the exact path set is
`!F -> 0`, `F && !G -> 0`, and
`F && G -> 0xffffffffffffffe4`. No concrete input sample replaces this symbolic
relation.

The lowest allocated stack address is S-1048 for public-entry RSP S; including
the incoming return word yields a 1,056-byte addressed span. All callee-saved
registers and both return control words are checked. The initial stack-probe
load is an arbitrary value that is overwritten before influencing any guard,
address or result. Outer caller debt and actual memory residency are not
qualified by this component result.

The archived report records 107 input, tool and output identities. Four
original objdump streams are retained separately, and both the captured
streams and final report were reread. The parent integrator fetched every
delivered blob and independently matched its complete byte count and SHA256
before this commit. The delivery manifest records the exact independent
reviewer and checker blob. No subject, compiler, linker, library or guest ran
during this static analysis; two read-only objdump processes did run.

This is a conditional mechanical relation under the documented x86-64,
SysV, accessible-stack and uninterrupted-execution assumptions. The Python
checker, decoder and finite instruction rules remain trusted code; they are
not a formally verified checker or a complete x86 model. There is no runtime
activation, syscall-12 qualification, process-limit ownership, physical heap
effect, full-kernel stack result or full Linux acceptance here.

The historical standalone checker is retained by this commit. A later
extraction into shared analysis code must carry its own exact-source reports
and preserve this record.
