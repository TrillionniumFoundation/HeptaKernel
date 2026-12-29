# Fixed original-C reference for bounded Linux string utilities

This fixture qualifies the ordinary userspace contract of four HIA exports:
skip_spaces, strim, sysfs_streq and strreplace. Its original source is
gregkh/linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The existing
source lock retains the complete five original files and their byte identities.
This additional host lock records exactly which bytes the C compiler consumes.

## Original code and compile boundary

The reference includes the complete original lib/ctype.c and original
include/linux/ctype.h. Five complete, byte-identical function regions provide
generic strlen and the four target functions. Their byte offsets, lengths,
SHA256 and parent identities are fixed. No target function is reimplemented,
renamed or edited. The complete lib/string.c and lib/string_helpers.c remain
retained as the region parents; their complete translation units are not
compiled. Original include/linux/string.h is retained as prototype evidence.

Exactly thirteen staged compiler input files are intended:

| Kind | Count |
| --- | ---: |
| Adapter translation unit oracle.c | 1 |
| Complete original ctype unit/header | 2 |
| Exact original function regions | 5 |
| Minimal types/compiler/ctype/export/string host headers | 5 |
| Total | 13 |

The future native harness must obtain the actual compiler dependency file,
canonicalize all paths against that staging tree and require precisely this
set. A planned set or a static include scan does not establish actual
compiler consumption. The reference library must export exactly the four
reference entry points and its observation getter, with no undefined imports.
All original helper symbols and the ctype table use hidden visibility.

The profile is GNU C11, GCC, LP64, eight-bit bytes and unsigned plain char.
The fixed unsigned-byte ctype table defines whitespace as 09..0d, 20 and a0.
The full raw old/new u64 replacement arguments are explicitly projected to
their low eight bits. Builtins, loop-to-library substitution, stack protector,
strict-alias assumptions and external standard headers/libraries are disabled.
The linker rejects unresolved imports. The exact flags, environment and
argument suffix are part of the host lock. Compile receipt, binary inspection
and dependency verification remain required before any native qualification.

The minimal string header retains the fixed public function signatures.
For generic strlen the explicit LP64 host size_t carrier replaces the
original header's __kernel_size_t spelling; this adapter does not compile
the complete kernel type environment.

## Bounded admission and observable results

Every declared view length is a complete unsigned 64-bit argument and must
lie in 1..4096. Shape rejection precedes all data reads. An admitted view
must contain a NUL; bounded discovery precedes any target mutation. For
sysfs_streq both lengths are checked first, then the first NUL in the left
view, then the first NUL in the right view. Even an empty left input does not
skip right-view admission. Rejection returns raw u64 -256 and enters no
original target.

skip_spaces and sysfs_streq read stable caller roots. strreplace receives
the actual mutable caller root; original byte stores, including replacement
with zero, determine its final state. Every returned pointer is represented
as a view-relative offset. The sysfs predicate returns zero or one. The
strreplace return is offset zero. Caller bytes beyond each operation's
mutation footprint, including bytes after the original NUL, remain intact.

### strim and the same-array prefix

The unchanged original strim forms s - 1 on an all-whitespace input. A
separate guard allocation or an integer-wrap compiler option cannot make
that pointer belong to the input array. This fixture therefore declares an
actual char bounded[4097] object and passes bounded + 1. Its retained prefix
byte is a member of the same object. Admission limits the copied input,
including its original first NUL, to at most 4096 bytes. Every pointer formed
by the original reverse scan, including its one-before-logical-view endpoint,
then remains within the same actual array object.

The adapter checks its prefix marker after the original call. It converts
the returned pointer to a relative offset and finds the actual first NUL in
the private post-call array. Empty original input performs no caller store.
For every nonempty admitted input it publishes exactly one zero byte at
that terminator, including a same-byte store when the original NUL stays in
place. It never copies the complete private array back. This preserves the
public contract's zero stores for empty input, one store for nonempty input
and untouched suffix bytes. An all-space input writes caller offset zero.

The original C mutation for strim occurs in this private prefixed array;
the adapter then publishes the one observed terminator position. It is not
a claim that the original strim operated directly on the caller allocation,
nor a measurement of intermediate C stores. Native tests must retain this
distinction in their scope, compare every complete before/after root and
include empty-input readonly and all-space boundary cases.

## Serial entry observations

Each wrapper resets a volatile u32 counter on entry, rejects inadmissible
input before incrementing it, and increments immediately before its one
original target invocation. The immediately following getter returns the
counter in its low 32 bits and zero in its high 32 bits. There is no kernel
WARN channel or warning counter in this fixture. A harness must serialize
each wrapper/getter pair and perform no intervening wrapper invocation.
The counter supplies no concurrency or thread-safety guarantee.

## Source gate and next qualification

Run the data-only source check with:

```sh
python3 -I -S -B tools/check_linux_string_util_v1_host_reference.py --report /absolute/new/source-check.json
```

The checker binds the complete lock, original parents, exact regions,
prototype text, every shim, adapter and documentation file, and the exact
thirteen-file staging layout. It reads source bytes only. It neither invokes
a compiler nor loads or calls any target library. Passing it establishes
source consistency; actual dependency consumption, stack analysis,
protected mappings, differential calls and saved-output replay are later
qualification stages.

All views in ordinary tests are resident; separate raw-pointer access-order
probes must explicitly state their inaccessible mappings. This fixture
covers no kernel execution, syscall, ownership transfer, concurrent mutation,
fault recovery or privileged memory operation. The default runtime and
full-Linux acceptance remain unchanged.
