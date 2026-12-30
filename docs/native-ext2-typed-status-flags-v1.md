# Typed descriptor shared-OFD status flags

The additive HIA owner routes F_GETFL and bounded F_SETFL through a separate
provider while retaining descriptor-local flags, read/seek, duplication,
replacement and close_range. Only the fcntl fallback changes; the owner has
128 functions, including 127 complete unchanged parent functions.

## Contract

The public entry keeps its image, 1,336,192-byte context and 4,096-byte output
views. The internal provider receives the whole mutable context as two machine
argument words. Complete owner, typed-row and mirror admission precedes full
syscall-number 72 dispatch. FD and command use low32; FD lookup precedes command
support. The image and output views remain unchanged.

| Request | Behavior |
| --- | --- |
| F_GETFL (3) | `(access - 1) \| 32768 \| append`; ignores the third argument. |
| Resident F_SETFL (4) | Changes shared-OFD APPEND (1024); advances its epoch once on change. |
| No-op setter | Succeeds without an epoch, including at UINT64_MAX. |
| Change at maximum epoch | EOVERFLOW before canonical mutation. |
| NONBLOCK, DIRECT or NOATIME | EOPNOTSUPP without canonical mutation. |
| Other argument bits | Preserve original low32 narrowing and ignored-bit semantics. |
| Ext2 directory/regular APPEND | EOPNOTSUPP before any context mutation. |

The ext2 APPEND restriction is an explicit Linux compatibility gap. Every
retained reader requires zero status flags; publishing APPEND would invalidate
live state. Resident aliases share the OFD change; independent OFDs, access
modes and descriptor CLOEXEC bits remain unchanged. O_DIRECTORY/O_NOFOLLOW
open-status representation, concurrent updates and default adoption remain open.

All three borrows end before the exact retained refresh updates typed OFD
epochs and copies the whole canonical mirror. Early shape, owner, number, FD,
unsupported-command and typed-APPEND refusals preserve the entire context.
Canonical successes and handled errors publish a normalized 96-byte reply.
The context remains exclusively owned throughout the complete call.

## Source and graph

The provider contains 35 functions: one new coordinator, 19 exact renamed
parent validation/lookup/refresh helpers and all 15 exact renamed canonical
status-flag functions. The author checks complete function and parent-source
inverses and pinned hashes. No original source or qualification identity changes.

The composition has nine objects, thirteen exports, twenty-two ABI records,
nine relocations and 7,328 metadata bytes. The new import uses two machine
words; prior imports retain six. Fresh qualification compiles every object
twice, binds the complete native text and metadata, uses the original prelink,
and checks every export against `3 * (body_bytes + 8) + 4096 <= 65536`.

Run the author with --check, tests/test_author_ext2_typed_status_flags_v1.py,
tests/test_ext2_typed_status_flags_v1_model.py, then the fresh native builder
tests/ext2_typed_status_flags_v1_build_support.py with --core-compiler,
--views-compiler-dir, --disjoint-compiler-dir and --output. The independent
native runner takes --graph-report and a fresh --output; its --verify-only
mode rereads complete saved state without additional subject calls.

Native execution and complete graph stack results are recorded separately
when performed. Default runtime selection is unchanged; full Linux acceptance
remains HOLD.

## Fresh graph qualification on 2026-12-30

The complete graph compiled successfully from 378 bound source inputs. Eighteen
subject compiler invocations produced nine identical object pairs; one further
compiler built the unchanged admission gate, which ran once. Complete native
text, import relocations and all metadata were checked. The final build report
passed its saved artifact and source reconstruction, retaining 448
output files. No kernel subject entry ran during this build.

| Complete export | Body bytes | Required policy bytes | Limit |
| --- | ---: | ---: | ---: |
| Typed descriptor dispatcher | 18,552 | 59,776 | 65,536 |
| New status-flags provider | 11,752 | 39,376 | 65,536 |
| Maximum: owned directory replay | 20,344 | 65,152 | 65,536 |

All thirteen export graphs passed. The maximum retains 384 policy bytes of
headroom; no stack limit or safety margin changed. The new provider's complete
43,307-byte native text is retained in its 44,416-byte object with SHA-256
`687c1baf98bbb67bb684c6cbfa38da2c4c111cf461c7a390758af8cd16b5f137`.
Four author/ABI regression tests and the separate five-test independent model
suite passed. Native owner execution and its saved journal remain separate
from these build and source results.
