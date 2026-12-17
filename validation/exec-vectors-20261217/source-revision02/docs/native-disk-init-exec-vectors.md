# Owned-user argv/envp capture for a private default-layout exec stack

`src/disk_init_exec_vectors.hepta` captures argument and environment vectors
through the existing owned-user planner and actual copy terminal. It then
constructs a complete, private 4096-byte initial stack for the default user
stack address `0x40002000`. It does not route syscall 59, select an executable,
change an FD or executable pin, allocate pages, publish a PTE, or switch a
live process to a new image. Full Linux acceptance remains **HOLD**.

The current source is an independently reviewable component candidate. The
author/recomposition, Python syntax, C fixture syntax and independent case
preparation have been checked. Released-compiler acceptance, complete native
stack measurement, native host execution and guest execution must be reported
from their actual later runs; this document supplies no assumed stack number.

## Actual provider path

The released `hepta.hia.program.userviews.v1` caller has one export:

```text
native_disk_init_exec_vectors(request:readbuf, owners:readbuf, work:mutbuf) -> u64
effects(privilege, read, write, trap)
```

Three pointer/length pairs occupy six machine argument words. The exact root
lengths are 96, 65600 and 20864 bytes. All three full-width lengths are checked
before any payload is read or written.

The caller has exactly two external call sites. It calls the unchanged
`native_disk_init_usercopy_plan(readbuf,readbuf,mutbuf)` and the existing
`native_disk_init_usercopy(readbuf,readbuf,mutbuf)` physical copy terminal.
The planner retains its original `native_disk_init_anon_ownership` edge.
Thus the closed component consists of four complete objects and three external
relocations. There is no new privileged import name, compiler profile or
allowlist exception. The kernel terminal retains its original six-scalar
machine ABI; no `.hia.kbuf` metadata is invented for it.

The production terminal requires a **4096-byte staging root**, even when only
one byte is copied. The component preserves that requirement. Its plan is
8-byte aligned, its staging area is 4-byte aligned, and its external work root
must be 16-byte aligned. `owners` must be the genuine page-aligned default
ownership root. The actual terminal independently binds its physical roots,
identity mappings, active CR3, selected PTEs and generation. Ordinary view
lengths alone establish none of those architectural facts.

## Request and selected image boundary

All twelve request words are little-endian u64:

| Offset | Field | Accepted value |
| --- | --- | --- |
| 0 | magic | `HKEXA001` |
| 8 | version | 1 |
| 16 | syscall | Exactly 59 |
| 24 | argv | Full user pointer, or zero |
| 32 | envp | Full user pointer, or zero |
| 40 | destination stack base | `0x40002000` |
| 48 | ELF entry | In `[0x40000000,0x40001000)` |
| 56 | PHDR | `0x40000040` |
| 64 | PHENT | 56 |
| 72 | PHNUM | 2 |
| 80, 88 | reserved | Zero |

The future exclusive exec transaction must derive these image fields from the
already admitted candidate and bind this request to that candidate. This
component does not replace ELF admission. Its geometry matches the existing
private image-plan owner's one code page and four BSS pages. It leaves the
older fixed `/bin/init` boot stack implementation unchanged.

## Capture rules

Capture begins with the original planner and terminal on a zero-count request.
This still validates the ownership and architectural terminal contract before
even a NULL/NULL vector request can succeed. The source accepts the default
initial owned pages and admitted anonymous pages. It does not treat the legacy
`0x600000` copy window as part of the different owned-user root.

Each vector pointer is read as one complete 8-byte interval. The native planner
must admit all eight bytes before the terminal is called. An unaligned pointer
may cross two admitted pages; a seven-byte prefix is refused without a terminal
copy. Vector-index multiplication and address addition are bounded before the
read, and high address bits are never discarded.

Each nonnull string is copied one byte at a time until its first NUL. The
component never probes the byte after that NUL. A terminating NUL at the end
of the last admitted page therefore succeeds even when the following page is
absent. Every individual read is planned in direction 0 (from user), so a
read-only source page is allowed. This deliberately conservative first source
does not batch reads or claim a performance target.

Repeated pointers and overlapping strings are allowed. Each logical entry gets
its own captured string and destination pointer. User bytes are captured once;
final layout construction uses only the private captures and does not reread
the vectors or strings. Caller exclusion must keep the original user memory,
ownership and mappings stable across the entire operation.

A NULL or empty argv becomes one empty `argv[0]`. A NULL or empty envp becomes
zero environment entries. Capture scans at most 441 logical strings in total,
including the normalized argument; final stack geometry can reject earlier.
With the required initial RSP headroom, at most 427 logical strings can fit,
and that limit is attainable only with sufficiently short contents. Every copied NUL counts
against the 4096-byte capture capacity. An exhausted bounded capacity is
E2BIG; inaccessible user memory is EFAULT. No vector or string is truncated.

## Private root layout and publication

| Offset | Bytes | Region |
| --- | ---: | --- |
| 0 | 4096 | Output stack page |
| 4096 | 64 | Output receipt |
| 4160 | 4096 | Captured strings |
| 8256 | 4096 | String-offset inventory |
| 12352 | 4096 | Private complete stack image |
| 16448 | 192 | Original usercopy plan |
| 16640 | 64 | Original usercopy request |
| 16704 | 4096 | Original terminal staging root |
| 20800 | 64 | Private counts and reserved scratch |

After request admission, the component initializes only bytes `[4160,20864)`.
It captures argv and envp, checks the full stack capacity, and constructs the
entire private stack before touching the output page or receipt. All normally
returned failures preserve the complete first **4160 bytes**, including an old
successful result. Private scratch may change. Both read roots and all user
source pages remain unchanged.

Only a **zero return from this invocation** permits a caller to consume the
output and continue its separately admitted exec transaction. A failed call
can leave the previous `HKEXV001` magic and complete old stack intact. That
retained receipt is not authority to commit a new image or to treat the failed
invocation as successful. A caller must bind the current return value and
request/transaction identity rather than polling the magic.

Let `a`, `e` and `s` be the normalized argument count, environment count and
total captured string bytes including NULs. The pointer/auxiliary area has
`8*(a+e+15)` bytes. Strings end at page offset 4096. RSP is the greatest
16-byte-aligned offset below the strings that fits that complete vector area.
After alignment, `RSP - stack_base` must be at least **128 bytes**. Otherwise
the component returns E2BIG before copying any byte to the output prefix.
The retained 128 bytes are inside the existing 4096-byte writable stack page;
the component neither grows the root nor changes any stack budget. This is
needed because the default layout has a guard page immediately below the stack
and provides no automatic stack growth: an initial push must not cross into
that guard. The reserve is a bounded initial allowance, not a promise that
arbitrary later stack usage will fit.
The output contains argc, argv pointers, NULL, envp pointers, NULL, and six
auxiliary pairs: AT_PHDR, AT_PHENT, AT_PHNUM, AT_PAGESZ, AT_ENTRY and AT_NULL.
Every unoccupied byte is zero.

These exact boundaries use the same six auxiliary pairs and no environment:

| Arguments | Captured bytes including NUL | Vector bytes | Aligned RSP offset | Result |
| --- | ---: | ---: | ---: | --- |
| 427 empty arguments | 427 | 3536 | 128 | Success |
| 428 empty arguments | 428 | 3544 | 112 | E2BIG; output unchanged |
| One argument with 3839 payload bytes | 3840 | 128 | 128 | Success |
| One argument with 3840 payload bytes | 3841 | 128 | 112 | E2BIG; output unchanged |

The 3839/3840 figures exclude the terminating NUL. The earlier source revision
allowed a 3967-byte payload or 441 empty arguments with RSP at the page base;
those inputs now fail the headroom check. Their original 127-case preparation
and eight original source identities are retained separately in `prepared-01`
and `source-snapshot-01`; revised evidence uses `prepared-02`.

After all construction succeeds, the complete private page is copied to the
output page. The receipt contains `HKEXV001`, version 1, stack base, RSP, argc,
envc, string bytes and vector bytes. Its magic is written last. There is no
fallible provider call after output publication begins. This is an ordinary
exclusive byte-publication contract, not multiword atomic visibility or
rollback after a hardware fault.

## Errors

| Condition | Full-width return | Output page and receipt |
| --- | ---: | --- |
| Root shape or request/layout invalid | -EINVAL | Unchanged |
| User address or complete pointer/byte prefix refused | -EFAULT | Unchanged |
| Logical count, capture, complete stack capacity or aligned RSP headroom exhausted | -E2BIG | Unchanged |
| Positive unexpected planner result or short/unexpected terminal return | -EIO | Unchanged |
| Negative original provider diagnostic | Same complete u64 value | Unchanged |
| Success | 0 | Complete new stack and receipt |

Malformed root shapes and request headers also preserve the entire scratch
root, because clearing occurs only after those checks. No negative diagnostic
is truncated, sign-reinterpreted as a byte, or converted into exec success.

## Build and test boundary

The builder accepts two independently qualified original reports:

```sh
python3 -B tests/disk_init_exec_vectors_build_support.py \
  --output build/exec-vectors \
  --user-views-compiler-dir /path/to/released/user-views-compiler \
  --usercopy-plan-report /path/to/fresh/usercopy-plan/report.json \
  --transfer-report /path/to/fresh/usercopy-transfer/report.json
```

It calls the original strict producer/provider verifiers, compiles the new
caller twice with empty PATH, verifies its three `.hia.uabi` records, links
the four sealed complete objects, and binds every text byte, export field,
external relocation and complete metadata section. The unchanged machine
stack analyzer measures the actual complete graph. The existing 262144-byte
syscall reservation and 3x+4096 margin are retained; the future full callback
still needs a separate exact-image proof. This component targets the future
execve syscall path. It has no boot-path admission and does not enlarge or
borrow the existing 65536-byte boot-stack reservation.

The independent model can prepare the bounded campaign without executing code:

```sh
python3 -B tests/test_disk_init_exec_vectors.py --prepare-only \
  --output build/exec-vectors-prepared
```

The prepared report says PREPARED and records zero native/guest calls. The
current 138 cases include NULL/empty vectors, non-ASCII/random strings,
unaligned and cross-page pointers, repeated/overlapping strings, NUL at page
ends, absent pages, read-only initial and anonymous sources, anonymous no-access
pages, high-bit and overflow addresses, exact/overfull string and pointer
capacity, malformed shapes/layout, and full-width/short terminal diagnostics.
They include the 427/428 empty-string and 3839/3840 payload boundaries, the
normalized empty-argv plus environment equivalents, and three failed calls
whose complete output starts as a previous successful stack and ready receipt.
The latter retain that output while marking it non-consumable because the
current return is nonzero.

The host path is separately available:

```sh
python3 -B tests/test_disk_init_exec_vectors.py \
  --native-report build/exec-vectors/report.json \
  --output build/exec-vectors-host
```

It links the real caller, usercopy planner and ownership objects with an
explicit C FROM_USER copy double. The production privileged terminal is never
loaded or executed on the host. The double selects only registered host
backings using the actual native plan; it never dereferences a user numeric
address as a host pointer. Every admitted 192-byte plan is independently
compared with the existing interval oracle, and the entire copy-call sequence
must match the independently authored vector oracle. Complete output bytes,
readonly roots, every registered user page and surrounding guards are compared.
Pre-call journals and complete post-call roots are retained before assertions.
`--limit` is a development subset and cannot qualify the complete campaign.

This host path remains a candidate until actually executed with the released
compiler. Its success would qualify ordinary captured bytes with a copy double,
not actual hardware permissions, fault recovery, a guest transition or live
exec. A real transaction must still provide filename resolution, candidate
and task identity, exclusive capture/commit, PMM and PTE ownership, final FD
and pin publication, authenticated TLS/image transition and architectural
return. AT_RANDOM, AT_EXECFN, credentials, general auxiliary vectors, larger
stacks, dynamic linking, signal semantics and SMP are outside this subset.
