# Native argv and environment construction for file-backed exec

The file-backed exec owner accepts multiple arguments, nonempty environments,
empty strings, repeated source pointers and strings longer than 63 bytes.
Native HIA validates both vectors and their strings in the existing captured
user page, computes the complete startup layout, copies its bytes and selects
the aligned user stack pointer. The existing file publisher and full-register
native IRET consume that result without introducing an assembly argument parser.

The input snapshot and output stack each remain 4096 bytes. The static ELF,
two-inode namespace, eight descriptor/OFD slots, exclusive ownership and
alternating frame banks retain their existing contracts. Full Linux acceptance
remains `HOLD`.

## Accepted input and exact capacity

The request still uses the original 4152-byte phase-0 format. Its `argv` and
`envp` scalars name vectors in the captured user range `[0x600000, 0x601000)`.
Each vector contains little-endian 64-bit pointers and a terminating null
pointer. Every nonnull pointer names a NUL-terminated string wholly contained
in the same snapshot. Vector pointers may be unaligned; different entries may
refer to the same string or overlapping strings. Each logical argument or
environment entry receives its own destination string and pointer.

A null `argv` pointer or an empty argument vector produces `argc = 1` and an
empty `argv[0]`, preserving the existing behavior. A null or empty `envp`
produces no environment strings. Invalid vector/string pointers or a missing
terminator before the end of the snapshot return `EFAULT`. A valid set of
strings and pointers that cannot fit its complete output stack returns `E2BIG`.
Neither a vector nor a string is silently truncated.

Let `a` be the normalized argument count, `e` the environment count, and `s`
the total bytes of their copied strings, including every NUL terminator. The
extended layout requires

```
8 * (a + e + 15) + s <= 4096
```

The fifteen fixed words account for argc, both vector terminators and six
auxiliary-vector pairs. Strings end at the top of the stack page. The pointer
and auxiliary-vector area begins at the greatest 16-byte-aligned address that
fits below the strings. Its contents are argc, argv, a null pointer, envp,
another null pointer, then AT_PHDR, AT_PHENT, AT_PHNUM, AT_PAGESZ, AT_ENTRY and
AT_NULL. Every unused byte remains zero.

Examples exercised by the independent native tests include a 3967-byte single
argument, 441 empty arguments, and an empty normalized argument accompanied by
440 empty environment entries. The next string/count boundary is rejected
when its full pointer/string layout exceeds the page. These are this profile's
capacities, not Linux's system-wide argument limits.

## Compatibility and publication

Previously accepted single arguments of at most 63 bytes with an empty
environment retain their entire old plan: stack pointer `0x601f40`, argument
string at `0x601fc0`, the same auxiliary words and identical zero padding.
The extended layout is selected only when the earlier argument-shape check
would return `E2BIG`. The new full vector scan then determines acceptance or
the precise pointer/capacity refusal.

The existing native phase-1/phase-2 logic recomputes the plan from the immutable
request and current canonical inode/descriptor state. It compares every
captured stack byte and the dynamic stack pointer before the existing paging
publication. No canonical state is changed by the admission and finalization
phases. The privileged publisher continues to compare all materialized code,
data and stack bytes before its parent-entry CAS. Successful exec records the
new stack pointer in the existing return state, and the native full-register
return enters the actual loaded ELF with that pointer.

## Independent execution

`tests/test_vfs_exec_vectors_native.py` compiles the owner twice with an empty
PATH using the locked kernel compiler and compares the native object with the
loaded shared-object text. A separate Python layout model checks every output
stack byte, including all pointer values, terminators, auxiliary fields and
padding. Inputs cover randomized strings, non-ASCII bytes, null vectors,
unaligned pointers, aliased strings, exact page limits and invalid endpoints.

The campaign also mutates every captured stack qword and the captured RSP,
executes protected read-only request/state pages, and compares representative
legacy phase-0 and phase-1 plans against the actual parent HIA source compiled
with the same compiler. Independently compiled HIA controls omit environment
copying, omit argc and reduce alignment to eight bytes; the external stack
model detects all three.

The real guest workload uses four arguments (`alpha`, an 80-byte string, an
empty string and a repeated `alpha` pointer) and two environment entries. The
identical 3247-byte ELF is written through canonical open/pwrite operations in
the guest and also executed with raw Linux execve on the host. Its entry code
checks all arguments, the environment, stack alignment and the auxiliary
vector before the original BSS, CLOEXEC, cursor, text-busy and file-write
checks. Native-return records independently expose the complete prepared
stack, physical pages, live canonical state and all fifteen restored GPRs.

The same workload retains materialization, CAS and CLOEXEC refusal/retry
cases, the real fault at the removed old code mapping, four native publication
or admission controls, and two native return controls. Every negative case
must reach its specific expected observation; a timeout or unspecified fault
is a failure.

The historical image archives remain immutable. Source changes are recorded
explicitly when current image hashes differ from their old hashes. Current
legacy exec and non-exec O_TRUNC programs are then executed again on PC and
Q35, with their Linux oracles, and their actual objects, images and logs are
archived before another configuration overwrites the build paths. For
unchanged historical inputs, the image-byte equality requirement is retained.

## Reproduction

```sh
make test-vfs-exec-vectors-native test-guest-file-exec-vectors \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  HEPTA_USER_FRAME_COMPILER_DIR=/path/to/user-frame-compiler \
  QEMU=/path/to/qemu-system-x86_64
```

The original `test-vfs-exec-image-native`, `test-guest-file-exec` and
`test-guest-file-exec-native-return` targets remain available for their
single-argument programs. The additional guest mode is `--vectors` on the
file-exec builder and native-return campaign.

General user-memory walking across pages, larger stack allocation, credentials,
AT_RANDOM/AT_EXECFN and the full Linux auxiliary-vector contract, dynamic
linking, signals, SMP publication and process teardown remain open.
