# Typed ext2 descriptor flags: F_GETFD and F_SETFD

This module adds descriptor-local F_SETFD to the existing typed ext2 owner
while retaining F_GETFD and the four public owner exports. Its contract covers
ordinary, exclusively owned resident buffers. The retained 2026-12-28 campaign
passed the complete graph build, both native campaigns and both saved replays.
It recorded 941 actual HIA subject calls; the two replays added none. The
[evidence package](../validation/native-ext2-typed-fd-flags-v1-20261228/README.md)
records the complete inputs and artifacts. Default runtime integration remains
false and full Linux acceptance remains HOLD.

## Source identity and exact derivation

The production inputs are
[ext2_typed_fd_flags_v1.hepta](../src/ext2_typed_fd_flags_v1.hepta) and
[native-ext2-typed-fd-flags-v1-abi.json](../compatibility/native-ext2-typed-fd-flags-v1-abi.json).
The identities below bind this contract to those complete files.

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| HIA source | 244,782 | 211b4ccee660f04154bb7c76b6e9b24f392d554dba5f1cdabc50ef8ea0d21424 |
| ABI document | 43,437 | 0d76f68ced0221d23cb24d7ea699b6a54534e9d17e1cee034293234e4a937b87 |

The source Git blob is 5afca498206a1ec9538f60c066709961aae6a903; the ABI
Git blob is 313d9233b4b54186d811779898cb147dc4db1879. The parent is the
244,244-byte regular-read dispatcher, source Git blob
aa57a3ba938a8b717dcedc255b97a7bc597a1bc8, with ABI Git blob
52ffc478709e3de2893e3d1d2de1bd5c22e8722a.

The deterministic [author](../tools/author_ext2_typed_fd_flags_v1.py) changes
exactly three complete functions: native_ext2_dir_fd_dispatch,
dfo_vfs_dense_seek_syscalls and dfo_vf_fd_flags. It preserves the other 125
complete functions byte for byte. Reversing the three substitutions must
recover the complete parent source. There are no added functions, exports,
imports or root shapes. The module remains at the ordinary limit of 128
functions, with 595 blocks and a conservative 3,859 nonempty indented IR-line
instruction bound; the retained block and instruction limits are 1,536 and
8,192. These source checks do not replace machine stack measurement.

The ABI pins the Linux reference to commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d, with fs/fcntl.c blob
9b71bc9d71d1591c16ed106384d6f07a18883d05 and
include/uapi/asm-generic/fcntl.h blob
883cfd7de2effaf9c8d1c0e7bf190c8bad1b5639. The supported operation boundary is
the two descriptor-flag commands below. Other fcntl commands retain the
owner's existing unsupported-command behavior.

## Interface and normalization

The public owner exports remain native_ext2_dir_fd_init,
native_ext2_dir_fd_open, native_ext2_dir_fd_dispatch and
native_ext2_regular_fd_open_v1. Each receives image:readbuf, context:mutbuf and
output:mutbuf, using six register words and the retained read/write/trap
contract. The context and output roots have exact lengths 1,336,192 and
4,096 bytes. All three roots must be valid, disjoint and resident; ownership
and image lifetime remain caller preconditions.

F_GETFD and F_SETFD enter through native_ext2_dir_fd_dispatch with this
saved-register request at context offset zero:

| Request byte offset | Interpretation |
| ---: | --- |
| 0 | Exact full 64-bit operation number 72 |
| 24 | Descriptor normalized to its low 32 bits |
| 32 | Command normalized to its low 32 bits: 1 is F_GETFD, 2 is F_SETFD |
| 40 | F_SETFD argument; only bit zero is retained |

F_GETFD returns the selected descriptor's close-on-exec flag, either zero or
one. F_SETFD stores argument bit zero as FD_CLOEXEC and returns zero. Every
other argument bit is ignored. This applies to admitted live descriptors of
kind 1, kind 2 and kind 3: ordinary memory files, ext2 directories and explicitly
bound ext2 regular files. F_GETFD ignores the argument.

Descriptor and command high bits are discarded independently. For example,
a descriptor word of 0x100000000 selects descriptor zero, and a command word
of 0xffffffff00000002 selects F_SETFD. An argument of 0x8000000000000001 sets
the bit, while 0x8000000000000000 clears it. The operation number is different:
0x100000048 does not select operation 72. Architectural syscall-number
normalization belongs to the outer caller.

## Descriptor state, aliases and generations

The flag belongs to a descriptor slot, so aliases that share an open file
description can hold different close-on-exec values. F_SETFD leaves the
shared open file description, its reference count, cursor, carrier, status
fields and generation unchanged. It also leaves all descriptor generations,
flag-row generation bindings and typed ext2 binding rows unchanged.

The canonical state occupies context bytes 704 through 9695. Its full
8,992-byte mirror starts at offset 9696. For descriptor f in 0 through 7, the
observable flag word is at 704 + 256 + 16*f + 8; the matching mirrored word
is at 9696 + 256 + 16*f + 8. Each word is a little-endian 64-bit zero or one.
Only the selected descriptor's flag value can change.

The other observable success effect is the retained 96-byte private reply at
offset 18688. F_GETFD writes the return value into its first word and clears
the remaining 88 bytes. F_SETFD clears the complete reply because its return
value is zero. Image, caller output, request, header, typed rows, all OFDs,
unselected descriptor flags and the remaining context bytes retain their
values.

This describes changed values, rather than a guarantee about which stores
execute. The unchanged refresh helper can rewrite already equal typed-row
fields and copies the complete canonical mirror. A same-value F_SETFD is
permitted and has no no-store or read-only guarantee. F_GETFD also normalizes
the private reply, so it does not promise an unchanged complete context.

Neither operation increments FD or OFD generations. An otherwise valid owner
whose generations are UINT64_MAX can still read or set its descriptor flag.
Allocation, close, duplication, replacement and cursor operations retain
their own existing generation and error rules. Setting FD_CLOEXEC records
the bit; this module does not perform exec-time descriptor closure.

## Refusal order and mutation guarantees

The outer dispatcher enforces its complete owner contract before routing.
For these flag operations, the externally visible order is:

| Priority | Check | Result on refusal |
| ---: | --- | --- |
| 1 | Exact context and output lengths | EINVAL, -22, before reading their contents or the image |
| 2 | Header/reserved fields, complete canonical graph, complete mirror equality, all eight typed rows | EIO, -5 |
| 3 | Exact full-width operation number | Unknown number: ENOSYS, -38, before descriptor lookup |
| 4 | For operation 72, low-32 descriptor range and live binding | EBADF, -9 |
| 5 | For a live descriptor, low-32 command is 1 or 2 | Other commands: EOPNOTSUPP, -95 |
| 6 | Admitted command | Read the descriptor bit or store argument bit zero |

For example, an invalid descriptor together with an unsupported command
returns EBADF. A malformed mirror combined with either error returns EIO.
The same malformed owner also precedes an unknown operation number. With a
valid owner, an unknown full-width operation returns ENOSYS even when the
supplied descriptor is invalid.

These flag refusal paths preserve the complete image, context and output.
The private helper's internal status codes do not replace the public order:
the full owner guard and descriptor lookup run before the command reaches
that helper. Unrelated read, pread, seek, metadata, enumeration and lifecycle
operations keep their documented parent semantics and error order; in
particular, their different scratch/publication contracts are not inferred
from the flag refusal guarantee.

The mirror detects currently observable disagreement with the last canonical
state published by this owner. It does not establish absence of an earlier
bypass mutation, detect every ABA history, or provide synchronization.

## Whole-graph requirements

The [builder](../tests/ext2_typed_fd_flags_v1_build_support.py) replaces only
the owner role in the retained seven-object graph. Enumeration, coordinator,
linear reader, snapshot, emitter and regular-read provider retain their
existing sources, imports and compiler assignments.

| Required composition property | Value |
| --- | ---: |
| Objects | 7 |
| ABI records | 18 |
| External relocation sites | 7 |
| Complete graph exports | 11 |
| Metadata bytes | 5,984 |

The four owner exports are only part of the eleven graph exports. Every
declared export requires a complete call-graph stack analysis. The existing
policy remains:

    required_stack = 3 * (complete_body_bound + 8) + 4096
    required_stack <= 65536

A source count or an ancestor's successful stack result cannot qualify this
changed graph. The builder attempts all eleven complete export analyses
before aggregate rejection. Its standalone graph result does not prove the
physical bootstrap stack, full-image four-stack requirements or resident fit.

The Core, Views and Disjoint compilers remain separate, explicit, qualified
inputs. Retain the qualification files alongside the binaries; a copied
compiler binary without its required bootstrap and qualification metadata is
insufficient. The existing [tool restoration guide](native-ext2-regular-fd-read-dispatch-v1-build.md)
describes the pinned 43-file qualified-tools capsule.

A successful fresh build requires two identical empty-PATH compilations for
each of seven roles, followed by the retained Core ABI gate compilation and
gate execution. Its required accounting is therefore 15 HIA compiler
processes and one native admission-gate call. These are acceptance
requirements, not measured results for a pending run. The build stage itself
must record zero calls to subject exports, zero guest executions and zero
privileged subject operations.

Run each stage from the repository root, substituting absolute paths to a
fresh evidence directory outside the checkout and to the qualified tools.
These commands use the system Linux Python selected for the retained campaign.
Prepare its explicit private temporary directory first:

    install -d -m 700 /absolute/fresh/temporary
    export TMPDIR=/absolute/fresh/temporary

    /usr/bin/python3 -I -S -B tools/author_ext2_typed_fd_flags_v1.py --check
    /usr/bin/python3 -I -S -B tests/test_ext2_typed_fd_flags_v1_model.py

    /usr/bin/python3 -I -S -B tests/ext2_typed_fd_flags_v1_build_support.py \
      --core-compiler /absolute/qualified-tools/core/native-compiler-rebuilt-2 \
      --views-compiler-dir /absolute/qualified-tools/views \
      --disjoint-compiler-dir /absolute/qualified-tools/disjoint \
      --output /absolute/fresh/flags-graph

The resulting report must be COMPILED and pass the builder's verify function
before either native campaign can load its linked ELF. Saved graph readback
uses --verify-report with the graph report path; it performs no new HIA
compilation or admission-gate call, but still uses the qualified decoder for
fresh stack verification.

## Native observations and independent laws

The [primary runner](../tests/test_ext2_typed_fd_flags_v1_native.py) compares
complete guarded buffers and returned values with the
[flag model](../tests/ext2_typed_fd_flags_v1_model.py). Its executed matrix
covers all three admitted kinds, normalization, invalid descriptors,
unsupported commands, malformed owners, terminal generations, and retained
ext2 lifetimes using 1024-, 2048- and 4096-byte block profiles. The retained
flows include duplication, replacement, read/seek/pread, close and descriptor
reuse. The campaign executed 398 isolated calls and 111 retained calls across
three flows, for 509 HIA calls in total. It separately ran 25 raw Linux reference
syscalls before the frozen loader's audit hook. The reported host kernel was
6.18.64; the pinned Linux source revision was not executed. Those 25 reference
calls are excluded from the HIA subject count.

The [independent runner](../tests/test_ext2_typed_fd_flags_v1_independent.py)
uses old fixture helpers only to provide initial image and context bytes.
It imports no candidate operation oracle. Its executed 432-call campaign
initialized and opened through the actual owner, filled all eight descriptor
slots with aliases, checked all 64 argument bits and all 32 upper bits of each
FD/command field, and compared complete allocations. Fifty-six separately
owned copies checked both orders for all 28 descriptor pairs. All eight
idempotence and terminal-generation cases passed, along with the refusal
cases. These are sequential owned-copy laws; they do not establish concurrent
execution safety.

Both runners retain the original loader bytes and its sealed memfd mechanism,
bind all eleven exports, and compare the complete ELF and loaded executable
text before and after subject calls. The original loader's audit hook
continues to reject direct process-spawn APIs and unrelated native loads.
The runners explicitly select Popen's fork/exec backend so a permitted
objdump invocation does not internally use a separately forbidden posix_spawn
event. This changes the Python subprocess backend, not the audit allowlist.
Use a Linux Python that exposes memfd sealing constants; missing constants
are an environment refusal, not a reason to weaken sealing.

    /usr/bin/python3 -I -S -B tests/test_ext2_typed_fd_flags_v1_native.py \
      --graph-report /absolute/fresh/flags-graph/report.json \
      --output /absolute/fresh/flags-native
    /usr/bin/python3 -I -S -B tests/test_ext2_typed_fd_flags_v1_native.py \
      --verify-only /absolute/fresh/flags-native/report.json \
      --output /absolute/fresh/flags-native-saved

    /usr/bin/python3 -I -S -B tests/test_ext2_typed_fd_flags_v1_independent.py \
      --graph-report /absolute/fresh/flags-graph/report.json \
      --output /absolute/fresh/flags-independent
    /usr/bin/python3 -I -S -B tests/test_ext2_typed_fd_flags_v1_independent.py \
      --verify-only /absolute/fresh/flags-independent/report.json \
      --output /absolute/fresh/flags-independent-saved

Native journals retain full before/after allocations, order, labels, return
values and executable identity. Saved replay regenerates the expected input
sequence and checks retained observations with zero new subject calls or
subject library loads. Replaying evidence is distinct from a fresh native
execution; graph readback can still execute objdump. Decoder events are
counted using resolved executable identity. Actual native-call attempts and
completed observations are recorded separately so a failed guard check does
not erase an invocation from accounting.

## Retained qualification and limits

The [2026-12-28 evidence package](../validation/native-ext2-typed-fd-flags-v1-20261228/README.md)
contains the final reports, full observations, source inputs and qualified
compiler artifacts. Each of the following execution stages completed with
process exit zero.

| Evidence stage | Retained final result |
| --- | --- |
| Exact source inverse | SOURCE_PASS in the graph binding: 128 functions, 125 unchanged complete parent functions, three exact substitutions reversed |
| Runtime and original-loader controls | PASS; zero HIA subject calls or subject-library loads |
| Seven-object graph | COMPILED; 364 source inputs, 15 HIA compiler processes, one native ABI-gate call |
| Complete export stack checks | All 11 PASS; maximum 65,152 bytes for native_ext2_dir_owned_replay against 65,536 bytes |
| Primary native comparisons | PASS; 509 HIA calls, one sealed subject-library load, three retained flows |
| Independent native laws | PASS; 432 attempted and 432 guarded completed HIA calls, one sealed subject-library load |
| Primary saved replay | PASS; 509 records, zero new subject calls, subject-library loads, compilers, gates or guests |
| Independent saved replay | PASS; 432 records, zero new subject calls, subject-library loads, compilers or guests |

The two native campaigns therefore account for 941 distinct subject calls and
two subject-library loads. The saved replays validate those same 941 records
and add no executions. The primary reader rejected five synthetic saved-data
mutations: wrong return, unrelated descriptor flag, mirror mismatch, descriptor
generation and reply-tail corruption. Those are observation-reader controls;
no compiled incorrect implementation was executed. The independent campaign
and its replay also retained the direct-spawn and unapproved-executable refusal
controls under the unchanged original audit hook.

The complete linked ELF has SHA-256
d7dfa32dc7cdab31fbae98c3b650ca351d221af3b82ec461e4985a28cee05b5d.
The final report identities below refer to paths relative to the campaign work
root; the package manifest binds their archived locations.

| Report | Run-relative path | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| Graph | flags/graph/report.json | 1081272 | b0363f5144991679d9ed351ae2ab5e67b606f24761bcda3eecf7e1ce5c73accf |
| Primary native | flags/native/report.json | 120079 | dae54a4245d9a45ce2be13f8e1621e8df6003bbc3d2ab85fa8eb94b3c84d3181 |
| Primary replay | flags/saved/report.json | 2758 | f763b96b8c79c3b7102300d651d036905934a8a3b7f449f32deb135740bd7664 |
| Independent native | flags/contracts/report.json | 110824 | 922faa7096b5693130ddcf5c034951d4441561e5f92887641e39917065375d50 |
| Independent replay | flags/contracts-saved/report.json | 2168 | 22d0e2b8975f066cbbeaab0400edd76257bcee8e8edca125691463009e707de9 |

Earlier files from the replaced execution host are unavailable. Its interrupted
independent run remains UNKNOWN and contributes no pass or invocation count to
this fresh campaign. Recovering source bytes with the same digest did not
recover those earlier graph or native observations; the measurements above
come from the newly retained reports only.

This contract requires exclusive lifetime ownership of canonical state and
typed bindings, a stable immutable mounted image, and valid disjoint resident
roots throughout each call. It excludes concurrent mutation or observation,
interrupt publication, unmapping, signals and faultable user access. Native
ordinary-buffer success does not establish SMP or hardware atomicity,
physical image ownership, usercopy/EFAULT behavior, pathname traversal,
regular-file writes, exec-time close-on-exec handling, or default kernel
syscall/boot adoption. F_GETFL/F_SETFL and other fcntl commands remain outside
this module's supported flag operations. Closing these broader integration
and execution obligations requires separately scoped implementation and
evidence; full Linux acceptance remains HOLD.
