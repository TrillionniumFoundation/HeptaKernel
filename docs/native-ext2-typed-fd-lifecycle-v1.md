# Native HIA typed descriptor close_range

The typed descriptor owner routes syscall `436` through a separately linked HIA
close-range provider. The owner retains its 128-function limit. The 23-function
provider contains exact renamed copies of the 22 canonical close-range
functions plus its ordinary borrowed-view wrapper.

The author checks complete inverses back to the flags owner and the canonical
provider source. Exactly three owner functions change: the dispatcher, its
number classifier, and the lifecycle router. The other 125 complete owner
functions remain unchanged. Existing lifecycle borrowing, loan endings,
typed-row refresh, and canonical mirror publication are preserved.

## State transitions

The outer entry is `native_ext2_dir_fd_dispatch(image, context, output)`. The
complete context is 1,336,192 bytes and the output view is 4,096 bytes. The
canonical state has eight descriptor slots and eight open-file-description
(OFD) slots. Resident-file, ext2-directory and ext2-regular typed rows share the
close-range operation.

The syscall selector is full-width. `first`, `last`, and `flags` come from
request offsets 24, 32, and 40 and are normalized to their low 32 bits.

| Request | Result |
| --- | --- |
| `flags = 0` | Close every live descriptor in the inclusive range; ignore holes. |
| `flags = 4` (`CLOSE_RANGE_CLOEXEC`) | Set selected descriptor CLOEXEC bits, preserving FD/OFD generations and shared positions. |
| `first > last` or unknown low-32 flag bits | `-EINVAL`. |
| Known UNSHARE bit with otherwise valid arguments | `-EOPNOTSUPP`. |
| Selected descriptor generation exhausted | `-EOVERFLOW` before descriptor mutation. |
| Aggregate selected references exceed an OFD's generation headroom | `-EOVERFLOW` before descriptor mutation. |
| No selected live descriptors | Success without consuming generation headroom. |

The complete owner/typed-row/mirror guard precedes argument routing. Closing a
descriptor advances its generation once and clears its binding and flags. The
shared OFD generation advances by the number of removed references. Remaining
aliases keep their binding and shared position. Removing the final reference
clears the corresponding typed row. CLOEXEC changes only descriptor flags, and
the complete canonical mirror remains synchronized.

The image and output views remain unchanged on every close-range outcome.
Handled errors preserve canonical state, typed rows, and the mirror while
publishing a normalized 96-byte reply. Invalid root shapes and common-owner
refusals retain their earlier return behavior.

## Native qualification

The composition has eight objects, twelve exports, twenty ABI records, eight
declared relocations, and 6,656 metadata bytes. All objects are compiled twice
with the pinned HIA profiles and an empty `PATH`. The unchanged native prelink
gate admits the whole graph, and complete linked text is matched against every
source object with only declared rel32 call sites adjusted.

Fresh qualification on 2026-12-28 completed the following gates. These results
come from the recovered execution campaign and its saved evidence; interrupted
earlier executions receive no native-call credit. The published evidence index
is [the lifecycle validation receipt](../validation/native-ext2-typed-fd-lifecycle-v1-20261228/README.md).

| Gate | Observed result |
| --- | --- |
| Complete source derivation | PASS: 125 unchanged owner functions, three changed owner functions with a full parent-source inverse, and 22 complete canonical provider inverses. |
| Independent model inventory | PASS: all 2,498 isolated cases evaluated. |
| Loader/runtime controls | PASS: six wrapper/binding substitution refusals, three process/phase refusals, and one approved decoder process; zero subject calls or loads. |
| Eight-object native graph | COMPILED: 17 HIA compiler processes, one native prelink gate call, and twelve passing complete export stack proofs. |
| Primary native campaign | PASS: 2,588 attempted, returned and completely observed calls; one sealed subject library load. |
| Independent retained contracts | PASS: 519 attempted, returned and passed calls, three alignments and 36 reuse cycles; one sealed subject library load. |
| Saved replay | PASS: all 2,588 primary observations replayed; zero new subject calls, subject loads, compilers or native gate calls. |

The unchanged stack policy is `3 * (body_bytes + 8) + 4096 <= 65536`.
The close-range export requires 31,120 bytes, the complete descriptor dispatcher
59,680 bytes, and the maximum export (`native_ext2_dir_owned_replay`) 65,056
bytes. All twelve exports were analyzed. These are standalone component
call-graph checks; physical bootstrap stack and full-image placement remain
separate requirements.

The new independent model selects descriptor sets and aggregates OFD references.
Its catalog contains 2,498 isolated cases over all three typed-row kinds,
occupancy patterns, shared/split OFDs, endpoint ranges, generation limits,
normalization and refusal precedence. The native run executed 2,160 range
cases, 288 range-boundary cases, 30 generation cases, nine root-shape cases,
eight owner-refusal cases and three full-width syscall-selector cases.
Three retained flows added 90 calls across 1,024-, 2,048- and 4,096-byte ext2
fixtures. Their actual init/open/dup/dup2/dup3 operations precede range changes,
shared reads, pread, final-reference closure and descriptor reuse.

The separate 519-call contract campaign checks retained ordinary allocations at
alignments 0, 1 and 7. Its own descriptor-set and aggregate-reference model
covers range refusals, shared positions, read/pread/seek follow-ups, replacements,
generation exhaustion and 36 close/reopen cycles. Its first recovered attempt
completed one correct native initialization, then stopped when the Python
fixture passed a `bytearray` directly to `ctypes.memmove`. Converting the caller
fixture to `bytes` fixed the harness; HIA sources and the compiled graph were
unchanged. The failed attempt and fresh `contracts-r2` result are both retained.
The successful campaigns therefore contain 3,107 checked subject calls, and
all fresh attempts together contain 3,108 returned subject calls. Twenty-five
raw host-Linux fcntl/dup reference calls are attributed separately.

The native runner saves complete before/after allocations in compressed
content-addressed blobs and binds the immutable library and full loaded text
on every call. Both native campaigns persist their attempted-call count and
pending request before crossing the FFI boundary, and count returned calls
separately. Saved PASS replay requires equal attempted, returned and completely
observed call counts. Saved replay reconstructs the exact case inventory and retained
requests without subject library loads or calls. Seven saved-observation
mutations test refusal of incorrect results, unrelated flags, generation
changes, mirror differences, reply tails and partial close on overflow.
These seven controls mutate saved observations; they do not claim compiled
incorrect-implementation executions.

The primary journal contains 2,588 rows and 4,447,130 bytes. Its SHA256 is
`57b83ec1bee85a9ff701afa3fc4e56bf34cdfb145f98540d97279d6afc2b322b`.
There are 5,143 compressed allocation blobs totaling 4,297,216 bytes. The
421,824-byte library has SHA256
`678ca21cd6cbc91046caf1f8d4aa5c13116d73b1df4e0a181cef7fced3b21e5f`;
its complete 403,910-byte loaded text has SHA256
`9e4a02e5ea07f5bec79749a1ae058f808b193af96a677d29ca190f5a21542f3b`.
Both identities are checked before and after every primary call.

Evidence paths below are relative to the fresh lifecycle work directory.

| Evidence | SHA256 |
| --- | --- |
| `graph/report.json` | `a959b148f65261d0aac5b5c7d3c1580f70ea4262f68c05cbb88b4f44c93ac497` |
| `native/report.json` | `7a2c89d811e6e20ca21afb9aa5bbb997df59bc743bc67d586d4c810d08bbcde4` |
| `contracts-r2/report.json` | `075cb3de9829078718682546c47812a76032a377e1d07a8177d5aa97e7d8afee` |
| `saved/report.json` | `f54c4448642f64025b14cf7d6f0dd8e221b1f75933b22bb5d7cc13761e497e2b` |
| Preserved failed `contracts/report.json` | `0e653a3591a177e7b4ff61408add1b4c90bed7570c82beb6173fadddf677d21f` |

The original immutable loader is retained. Linux Python must expose the memfd
seal constants; the runner records the exact interpreter and checks those
features before graph verification. It selects the subprocess backend admitted
by the unchanged audit gate. Runtime controls verify that approved decoding
works while direct spawn, unapproved executables and decoding outside the
verification phase remain refused. Six additional substitution controls cover
the wrapper code, wrapper globals, generator globals, missing closure,
closure/wrapped-function mismatch, and loaded-binding globals. These controls
do not modify the source-pinned loader or execute subject code.

The qualified run used system Python 3.13.5 with `-I -S -B`. Reproduce it from
the repository using a fresh work directory outside the checkout. The Make
targets select that interpreter, keep temporary files inside the work tree,
and restore the complete compiler qualification profiles.

```sh
lifecycle_work=/absolute/path/to/new-lifecycle-work
make -f tools/ext2_typed_fd_v1.mk \
  TYPED_FD_V1_FAMILY=lifecycle TYPED_FD_V1_WORK="$lifecycle_work" \
  restore-ext2-typed-fd-v1-tools check-ext2-typed-fd-v1-source \
  build-ext2-typed-fd-v1-native
make -j2 -f tools/ext2_typed_fd_v1.mk \
  TYPED_FD_V1_FAMILY=lifecycle TYPED_FD_V1_WORK="$lifecycle_work" \
  test-ext2-typed-fd-v1 test-ext2-typed-fd-v1-contracts
make -f tools/ext2_typed_fd_v1.mk \
  TYPED_FD_V1_FAMILY=lifecycle TYPED_FD_V1_WORK="$lifecycle_work" \
  verify-ext2-typed-fd-v1-saved
```

Every campaign refuses an existing output directory. A retry must select a
different output variable, for example `TYPED_FD_V1_CONTRACTS_OUTPUT` for the
retained-contract campaign. Keep failed outputs alongside successful retries.

This operation requires a stable exclusively owned descriptor domain. UNSHARE
and thread sharing, faultable user access, complete process lifetime, default
guest adoption and full Linux acceptance retain separate integration work.
The component performs no physical reclamation or privileged operation.
