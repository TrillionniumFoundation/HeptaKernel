# Fixed Linux UCS-2 length and UTF-8 helpers — source-only preparation

This component prepares five ordinary string-library functions from fixed Linux commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The HIA module, exact source locks,
independent model, literal vectors and typed source interpreter are supplied for review.
**No author check, model campaign, HIA interpretation, compiler, original C or native
subject has been run for this component at this preparation stage.** A future PASS
must cite the actual separately authorized process and retained observations.

The snapshot is based on HeptaKernel main f9b893bd30a3fd8b12de5375d927e36ead7a8d60.
It is an independent source snapshot, without a .git directory, and is not described
as a complete Git checkout. Git trees, commits and refs are not modified.

## Scope and upstream identity

The complete original source is
[lib/ucs2_string.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/ucs2_string.c),
Git blob 1f7dd4eb640a873e32fac47494cacc3a0823f579. The complete declared header is
[include/linux/ucs2_string.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/ucs2_string.h),
Git blob c499ae809c7d991cca9e9ed652167f4d89e8e700. Both are retained unchanged under
tests/linux_reference/ucs2_v1_locked/. Exact full-file and function-region SHA-256,
Git blob identities and byte offsets are recorded in the Linux source lock.

The five included operations are ucs2_strnlen, ucs2_strlen, ucs2_strsize,
ucs2_utf8size and ucs2_as_utf8. The original file also contains ucs2_strscpy and
ucs2_strncmp. Those two APIs, including strscpy's WARN_ON_ONCE behavior, are not
implemented by this module.

At the pinned main, complete src, compatibility, tools and tests subtrees returned
654,566,985 and5160 entries respectively, all with truncated=false. No UCS-2,
UTF-16 or Unicode path was present. The repository UCS2 code search returned no
matches. Complete existing ordinary linux_string and linux_substring HIA modules
were read to check their public exports: they operate on byte strings and contain
none of these five functions. This is a fixed-commit gap finding, not a claim
about future main revisions.

A default-branch upstream search found a later lib/tests/ucs2_string_kunit.c.
Fetching that exact path at the required fixed commit returned an actual404;
the response is retained. Later upstream code or tests are not substituted.
The supplied literals are independently authored and are not represented as
executed Linux KUnit tests.

## Real callers

The retained complete
[fs/efivarfs/vars.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/efivarfs/vars.c)
uses ucs2_strnlen to measure EFI names and ucs2_strsize to locate the byte-sized
description inside a load option. efivar_get_utf8name first obtains ucs2_utf8size,
allocates room for the converted name and GUID suffix, and calls ucs2_as_utf8
with exactly the name's byte size. It then writes '-' at the returned-size
boundary. efivar_validate likewise converts with the exact byte size and
explicitly supplies its own trailing zero afterwards. These callers make the
converter's exact-fill/no-terminator behavior material.

The retained complete
[drivers/firmware/efi/apple-properties.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/drivers/firmware/efi/apple-properties.c)
uses ucs2_as_utf8 while unmarshalling property-name data. These ordinary firmware
string operations are examples of consumers; no firmware operation is executed.

## Public owned-view ABI

The ABI is versioned and uses little-endian16-bit code units represented by byte
views. A source view may be unaligned. Its complete declared byte length must be
even and in 0..INT64_MAX; consequently its largest allowed value is
9223372036854775806. A destination view, present only for conversion, has a
complete byte length in 0..INT64_MAX. There is no 4096,8192 or16384 production cap.

| Export | Logical arguments | Physical words | Effects |
| --- | --- | ---: | --- |
| native_linux_ucs2_strnlen_v1 | source:readbuf, raw_maxlength:u64 | 3 | read, trap |
| native_linux_ucs2_strlen_v1 | source:readbuf | 2 | read, trap |
| native_linux_ucs2_strsize_v1 | source:readbuf, raw_maxlength:u64 | 3 | read, trap |
| native_linux_ucs2_utf8size_v1 | source:readbuf | 2 | read, trap |
| native_linux_ucs2_as_utf8_v1 | source:readbuf, raw_maxlength:u64, destination:mutbuf | 5 | read, write, trap |

Each view contributes its address and full byte length. All returns are u64.
The raw maxlength scalar keeps all 64 bits. strnlen interprets it as a code-unit
limit, strsize interprets it as bytes and scans floor(maxlength/2) units, and
as_utf8 uses it both as the output-byte capacity and as the initial scan's
code-unit bound, exactly as the original does.

Metadata rejection and a missing required source code unit return
18446744073709551360, the u64 representation of-256. The destination remains
completely unchanged. Under these view bounds, valid lengths and byte sizes
cannot equal that reserved value. The ABI does not claim that the original
unbounded-pointer C function itself returns this adapter error.

All metadata shape checks precede data loads. Conversion also requires the
complete raw maxlength to be no greater than the destination view length.
This is a content-independent sufficient capacity condition. Bytes after that
capacity in the destination view and every enclosing-root byte outside the
view remain unchanged.

Every metadata-admitted view must actually be resident for its complete
declared length. Distinct roots are physically disjoint; readonly source data
is stable and the destination is exclusively owned for the call. This does not
admit fabricated large declared lengths backed by shorter allocations.
Catalog metadata-rejection probes are kept distinct from admitted owned views.

## Exact code-unit semantics

The original typedef is u16 ucs2_char_t. The selected original-C interpretation
is little-endian LP64: u16 is unsigned16, unsigned int is32, and size_t and
unsigned long are64. The declared length/size functions return unsigned long.

A zero16-bit code unit terminates a string. A zero byte inside a nonzero unit,
such as the low byte of 0x0100, does not terminate it. No normalization, replacement
character or Unicode validity filter is applied. Values in 0xd800..0xdfff are
handled independently as3-byte encodings; a surrogate pair becomes6 bytes, not
a combined4-byte UTF-8 sequence. Noncharacters0xfffe and0xffff also become their
direct3-byte encodings.

ucs2_strnlen stops at the earlier of a zero unit and its unit limit. Reaching the
limit does not require a terminator after it. ucs2_strlen is the same operation
with ULONG_MAX. ucs2_strsize returns twice the bounded unit count and excludes
the terminator. An odd byte maximum is floored, so maxlength1 can return0
without reading source data.

ucs2_utf8size adds1 for nonzero units below 0x80,2 below 0x800 and3 for every
remaining unsigned16 value, stopping at the first zero. The HIA loads each unit
once; the original C spelling may load it for both the condition and body.
Stable readonly ownership makes the resulting value identical. This module
does not claim matching compiler-generated native load instructions.

## Conversion pre-scan and writes

The exact original pre-scan is limit=ucs2_strnlen(src,maxlength). It completes
before the first output store. It may need source units that the later
byte-capacity loop will not encode. For example, a single nonterminated0x0800
unit with output capacity3 is refused by the bounded adapter because the
original pre-scan would next read another unit. The adapter does not first
write its 3-byte encoding and then report the shortage.

After a successful pre-scan, whole1/2/3-byte encodings are written in increasing
destination order. If the next unit does not fit, conversion stops before any
byte of that unit is stored. One trailing zero is written if and only if
remaining capacity is nonzero. Exact-fill conversion does not write a zero,
and maxlength0 performs no source or destination data access after metadata
checks. If the first unit is too wide for a positive capacity, the original
still writes a zero at destination[0].

The original comment says the return is a count of characters, but the actual
return expression is j, incremented for every emitted byte. The exported
result therefore counts bytes. Conditional termination is a real store,
including a same-byte zero store when the caller already supplied zero there.

The original loop variable i is unsigned int. HIA explicitly applies
(i+1)&0xffffffff after each emitted code unit. If the pre-scan limit is at least
2**32, the index can repeat while byte capacity continues decreasing. The
independent model represents this as a repeated first 2**32-unit encoding cycle.
A symbolic literal documents a 2**32+1-unit witness where failing to wrap changes
the final output byte. It is algebraic evidence only, not a huge allocation,
source-interpreter execution or native observation.

## Total-domain bounds and termination

Let V be the even source byte length and U=V/2. A code-unit load is permitted
only with 0<=i<U. Its byte offsets2*i and2*i+1 are below V; arithmetic fits in
u64 and in the nonnegative signed64 view-length range. The private load helper
is reached only from guarded scan, size and conversion blocks.

All forward scan indices increase by 1 until a zero, the requested limit, or
the end of the declared units. Reaching the end with another required read
returns the adapter refusal before loading outside the view. The conversion
pre-scan result is at most U, so its index test also bounds every later load.

For utf8size, the sum is at most 3*U, strictly below 3*2**62 and hence below 2**64.
No mathematical overflow is lost. strsize is at most 2*U<=INT64_MAX-1.
For conversion, written+remaining=maxlength<=destination_length<=INT64_MAX.
Each emitted width is checked before stores and subtraction. The final NUL
store occurs only when written<maxlength. The remaining-capacity variable
strictly decreases on each emitting iteration, even when the 32-bit index wraps.

Conservative source-interpreter instruction bounds are64*U+128 for the
readonly helpers and128*(U+M+1)+512 for conversion, with M=maxlength.
Byte-load bounds are2*U and2*(U+M); conversion stores are at most M.
Metadata refusals have zero data loads and stores. Total access counts and
maximum byte offsets are reported separately. These symbolic bounds use
mathematical integers; they are not fixed small production limits and do not
change any other component's budget.

## Independent source preparation

The typed author binds the whole module to one exact correct template or
exactly one of three declared single-point incorrect templates. It then checks
typed block-local operands, function-wide SSA uniqueness, edge arity/types,
internal call signatures/effects, reachability, view origins, nonrecursion,
at most 16 instructions per block and at most 16 parameter words per block.
The public contract accepts only the complete correct template. The complete
reviewed string-util author and evaluator are retained as donors; the four
parser definitions and instruction-dispatch core are reused byte for byte
and bound by exact region identities.

The independent model uses LE16 unpacking, immutable lists, Python per-unit
UTF-8 encoding with surrogatepass, cumulative byte boundaries and periodic
prefix algebra. It does not import the HIA parser or author. Hand-authored
literals cover bounded/no-NUL paths, odd byte budgets, early zero units,
all width boundaries, surrogate/noncharacter behavior, pre-scan shortage,
conditional NUL and ignored tails. The source catalog also contains aligned
and unaligned enclosing-root views, long ordinary resident examples and
full-u64 metadata refusals. No count is described as executed until the
corresponding actual process completes.

The source interpreter records every load as10 bytes: root-u8, relative-index-le64
and value-u8. There is no 16-bit trace-index ceiling. Every store records the
before/after byte, instruction count and preceding load count. Replaying this
ordered data must reconstruct the complete final bytearrays. It also keeps a
separate maximum access offset. An eight-call same-allocation conversion
sequence includes two explicit caller updates and preserves real Python
bytearray identities; it does not claim native allocation reuse.

Three exact incorrect witnesses are prepared: strsize returns units instead
of bytes; conversion uses a wrong3-byte threshold; final termination stores1
instead of 0. Their outputs are explicit literal counterexamples. Undeclared
combinations, guard bypasses and type/CFG edits are structurally rejected by
the prepared checker, subject to its future actual execution.

## Stage boundary

Preparation writes files, records original GETs, checks byte identities and
may parse Python syntax. It does not call the author, model, source interpreter,
original C or native machine code. Root review precedes any such source
campaign. Machine stack usage and native behavior remain unmeasured.
No native build, library load, decoder, guest, firmware consumer or reference
update is performed. All platform-stopped work remains stopped; this independent
ordinary Unicode-string component does not provide a workaround for it.
