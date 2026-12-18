# PMM integrity: packed find-bit composition

## Frozen boundary

Original a267c12141c98f511052dc8b5568ed4a800fe7e9 is the existing standalone
PMM bitmap checker. Candidate d6415ccc5bff5073c095cc8bd4aa72559d1ac51d is an
inactive .in source. It adds explicit link-views/f0 declarations and two packed
imports, and replaces the complete nine-block manual scanner with five blocks.
The entry body, borrow.read/loan.end, all admission blocks, the final return
suffix and read_word are unchanged. Three functions and eighteen complete
original blocks remain. A complete two-context inverse restores the original.
No store, dynamic subview, new loan, allocator or boot101 change is introduced.

The separate eafb204d33ed6425d2802e02a54e6407ce80146e comparison baseline changes
only the v8/profile/export declaration and public source name to
pmm_integrity_baseline. All scanner bytes and instructions remain original.
This symbol allows both versions in one C executable. Candidate f0 preserves
the original test's three pointer/length pairs and u32 return. Neither
adaptation claims emitted code equality or qualification before compilation.

The two disk_init PMM sources are initialization/publication coordinators;
their pmm_empty scan checks admission, not free-page selection. They differ in
five fixed address literals. The ready bitmap is a scalar circular selector
with 64/65 sentinels; composing a readbuf helper would change that API. This
standalone integrity scanner is the smallest direct compatible consumer.

## Memory and integer bounds

Let N be pages, R reserved prefix, F declared free count and B=ceil(N/8).
The unchanged prefix checks request length24, state length>=64, exact
magic/base/N/R identity, 1<=N<=65536, R<=N, page alignment, physical range below
2^52, F<=N-R, state length>=64+B, and zero header padding at40..63.

The candidate searches the existing entire state readbuf at fixed bit offset
H=512. Define C=H+N, P=H+R and E=H+8B. Both C and E are <=66048. Additions,
multiplication by8 and advancing a found bit by1 cannot wrap. Both searches
require at most ceil(E/8)=64+B<=8256 readable bytes, already admitted.

The packed next-bit contract returns the least matching bit >=offset and
<size, or size; offset>=size performs no read. Its full-word prefix and checked
byte tail need only ceil(size/8) bytes. Header bits are below every query offset.
The state need not pad its last bitmap to64bits: N=63/64/65 requires72/72/73
bytes respectively. Extra state capacity is ignored. This is a stable,
single-owner read-only component contract, not pointer authentication or
concurrent allocator admission.

## Complete scan equivalence

The original visits [0,8B), rejects zero bits below R, counts zero bits in
[R,N), rejects set padding bits in[N,8B), then compares the count to F.

The candidate starts cursor=H and seen=0. next-zero(state,C,cursor) finds the
least zero q<C or returns C. If q<P, q-H is an unallocated reserved page and
returns the same status4. Otherwise exactly one free bit is counted and cursor
becomes q+1. The search contract guarantees that no zero is skipped or repeated.
The invariant is that seen counts all usable zero bits passed so far and no
unexamined zero lies below cursor. Cursor strictly increases and stays<=C, so
there are at most N counted zeros and one final no-match query. R=N is valid:
any zero refuses; all-set state yields seen0.

After exhaustion, next-set(state,E,C) checks exactly the final padding bits.
A result<E returns4; result E reaches the original completed(F,seen) block,
which returns0 iff the count agrees and5 otherwise. C=E makes the padding
query a no-read operation. A reserved-bit or tail defect therefore still
outranks free-count mismatch. Earlier shape/metadata/geometry/header-padding
priorities remain unchanged. Reads may be coalesced or skipped, but all are
within the admitted stable bytes. Both versions are entirely read-only.

## Frozen finite regression

The fixture has608 literal records: expected status counts0:542,1:10,2:7,
3:17,4:30,5:2. It covers1..65536-page boundaries,55/56/57,63/64/65,71/72/73,
127/128/129, R=0/R=N, full/free/alternating patterns, exact minimal storage,
extra0xff capacity, reserved and tail defects, wrong count, and combined
priority cases. Four header-only records fail metadata or geometry before a
bitmap read. In the end placement, byte64 is already inaccessible.

A separate linear C byte/bit oracle checks each fixed expected status before
calling either HIA version. For every record, three separate guarded roots are
placed at page start, exact trailing guard boundary, and start+1. Their entire
data and canaries are read-only during calls and compared after each call.
Zero-length roots can point directly at the guard page. Planned counts are
1824 baseline plus1824 candidate entries,3648 total; these are not actual calls.

## Concrete execution boundary

Reuse exact original58c compiler and original9db/fdaff/def405 helper bodies.
Compile each new consumer twice; reuse packed444ce06 and providerff34 objects
without recompilation. Four-object typed closure expects10 exports,4 imports,
4 external CALLs and4608 metadata bytes. The actual GCC14 link must preserve
whole HIA text except those four rel32 patches and complete metadata.

One finite native run is planned. Existing limits stay120s per compile/GCC,
60s native,600s session,128MiB physical task plus actual tools and conservative
expanded archives,64MiB per member. All inputs/tools are reread and complete
commands/streams/objects/C intermediates/executable/report are archived.
A dedicated runner adaptation and its complete inverse still require ROOT
review before execution. Compiler/link/native/allocator/guest/boot results
remain null. No raw-pointer Linux C ABI or live allocator integration is claimed.
