# Linux in_aton R2 — ordinary native qualification and retained evidence

## Completed result and scope

The R2 bounded HIA adapter `native_linux_in_aton_v1` completed ordinary user-space
qualification against the fixed Linux `in_aton` implementation. The campaign
made 1,200 HIA calls, 1,200 C wrapper calls and 1,200 getter calls. The getter
observed 1,153 entries into the original C algorithm. The correct HIA
implementation was called 1,197 times; three calls exercised three separately
compiled incorrect implementations.

The sole independent public saved-record replay passed: 515 input files,
159 malformed-record refusals, four recomputed static builds and four export
paths. Four decoder processes, four paired spawn observations and four blocked
execution probes are recorded. The replay made zero new HIA calls, original C
wrapper/getter calls, compiler calls, library loads or target-child launches.
No separate producer replay was added.

This qualification concerns a stable resident read-only buffer, ordinary
user-space execution and a fixed little-endian LP64 compiler environment.
Networking-stack integration, guest execution, physical memory, privileged
operations and default runtime adoption are outside this result.
`default_runtime_adopted=false`; `full_linux_acceptance="HOLD"`.

The original source-only document at
`docs/native-linux-in-aton-v1.md` remains byte unchanged. This separate document
records the completed native observations without rewriting historical
source-only or pending-execution reports.

## Public ABI and exact numerical behavior

| Property | Contract |
|---|---|
| HIA export | `native_linux_in_aton_v1(source:readbuf) -> u64` |
| Logical parameter codes | `[6]` |
| Physical argument words | Pointer and full-u64 length: two words |
| Export effects | Read plus trap, code 10 |
| Successful result | The original 32-bit `__be32` value, zero-extended to u64 |
| Bounded refusal | `18446744073709551360`, the u64 representation of -256 |
| Source extent | At most `9223372036854775807`; a larger extent is rejected before data access |
| Empty extent | The first required read is unavailable; refusal without a data access |
| Source writes | None |
| Caller responsibility | Resident stable extent; no concurrent mutation or MMIO |

This API retains the permissive original algorithm. It is not a strict dotted
decimal validator and does not acquire the semantics of `in4_pton` or a libc
address parser.

The parser accumulates exactly four groups. Dot and newline are separators.
Every other non-NUL byte participates in the arithmetic, including nondigits
and bytes with bit 7 set. Plain `char` is signed in the locked C environment,
so those bytes undergo the original signed promotion before subtracting ASCII
48. Multiplication, addition, shifts and group composition retain the original
32-bit wrap behavior. Each whole group is ORed into the shifted accumulator;
it is not truncated to an octet before that OR.

NUL ends the current group and supplies zero remaining groups without advancing
the cursor. Repeated visits to the same resident NUL therefore remain possible.
A fourth separator ends the operation without requiring a subsequent byte.
Unused suffix bytes are not scanned and need not contain NUL. A required byte
outside the admitted extent causes bounded refusal and preserves the complete
source allocation. Admission performs no blanket NUL prescan.

The final numerical word is byte-reversed for the fixed little-endian host,
matching the original `htonl` chain. For example, the memory-order result for
`1.2.3.4` is represented by the zero-extended scalar `0x04030201` on this
target. Porting the environment requires a new explicit byte-order qualification.

## R1 failure is preserved

R1 had a real compiler admission failure. Its source-only evaluator had passed,
but the private byte-order helper used checked shifts while declaring no trap
effect. The fixed disjoint compiler rejected the first subject compilation.

| R1 observation | Recorded value |
|---|---|
| Outer process | `1a2c4ad2ac5-49c7-1bfa1` |
| Outer terminal | Exit 2, complete stdout 353 bytes, stderr 1,339 bytes |
| First subject compiler | Exit 2 |
| Compiler stdout | Empty, SHA-256 of the empty byte sequence |
| Compiler stderr | Empty, SHA-256 of the empty byte sequence |
| Subject compilation attempts | One |
| Second subject / core gate / target calls | Zero |
| Failed build report | 1,823 bytes, SHA-256 `fb1fed16b1bb0a9ecd18cef9602d7ae703a813ac413f3c19f1e56aa99e499aca` |

The static diagnosis identifies the fixed operation-effect requirement.
An internal error-code path numbered 65 was inferred from that source contract;
65 was never observed in the actual compiler output or terminal status.
The archive retains both facts without substituting the inference for exit 2.

R1 source bytes were 4,203 bytes,
SHA-256 `c08fa35d4b07002e675f96bd85f50c93abef4c159a85096ec9aaf8cab5aec35a`.
R2 is 4,207 bytes,
SHA-256 `37ad5e8ae9f3232580e0bce4c0e7b748b010a0fcfc15f92239f04522d3f00704`.
The HIA delta is exactly `effects() -> effects(trap)` on the private helper.
The numerical HIA body and public ABI parameter/effect codes did not change.

The R2 author adds an independent checked-shift effect check using the retained
fixed effects-contract source. Restoring the complete old private header is an
explicit rejection witness. All four generated templates and seven structural
refusals passed the actual R2 author stage. The prior author, source, failed
compiler input, empty compiler streams and all failure receipts remain retained.

## Source interpretation and R2 input binding

The actual R2 source campaign recorded:

| Saved source-stage evidence | Count |
|---|---:|
| Ordinary catalog calls | 1,102 |
| Explicit logical invalid-shape calls | 3 |
| Same-object calls | 4 |
| Incorrect-template calls | 3 |
| Total interpreted source calls | 1,112 |
| Virtual byte loads | 9,552 |
| Virtual stores | 0 |
| Caller updates | 2 |
| Existing literal checks | 13 |

A separate data-only audit checked every recorded root, load position, loaded
value and saved result, together with all 11 R2 source inputs. It compared the
complete R1 and R2 journals. Every numerical, case and access field matched;
only four occurrences of the reused root's process-local object identity
differed. The saved caller-update bytes were identical. Each run's own
same-object continuity was checked independently.

That audit did not execute the author, mathematical model, source interpreter,
literal-check function, compiler or native library. The source report's 13
literal checks were only checked as an existing report count.

The R2 native snapshot is independent of R1:

| Snapshot relationship | Files |
|---|---:|
| Unchanged original files | 76 |
| Changed existing files | 12 |
| Added inert effects-contract fixture | 1 |
| Complete snapshot | 89 |
| Actual native runtime input closure | 88 |
| Historical R1 synthetic runtime closure | 87 |

The old 87-input synthetic preflight remains explicitly historical. No new R2
synthetic campaign was run or claimed. The exact R2 workspace and delta bind
the corrected HIA, author, ABI/source lock, three incorrect HIA files and
dependent C/checker/main pins. The nine C compilation inputs, memory harness,
saved reader and Make implementation bytes are unchanged. The main harness
changed only nine fixed metadata/pin lines.

The actual completed native report binds the expected 88-file R2 closure and
its full copied source-input tree. The extra complete-snapshot file is the
historical main source document, which is outside runtime qualification input.

## Fixed original C reference

The original Linux revision is
`gregkh/linux@7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
Complete original files remain in
`tests/linux_reference/in_aton_v1_locked/`.

The C reference uses the unchanged original `in_aton` region from
`net/core/utils.c` and the exact original byte-order/declaration chain.
The complete original translation unit and headers are retained as provenance;
only the explicitly named original regions were included in compilation.

| Included region | Complete original parent | Byte offset | Bytes |
|---|---|---:|---:|
| Builtin-bswap configuration | `include/linux/compiler-gcc.h` | 1,767 | 185 |
| `__swab32` conditional | `include/uapi/linux/swab.h` | 3,077 | 208 |
| `__cpu_to_be32` | `include/uapi/linux/byteorder/little_endian.h` | 1,934 | 57 |
| `___htonl` | `include/linux/byteorder/generic.h` | 4,731 | 37 |
| `htonl` | `include/linux/byteorder/generic.h` | 4,880 | 29 |
| Public declaration | `include/linux/inet.h` | 2,272 | 40 |
| Complete `in_aton` function | `net/core/utils.c` | 1,176 | 342 |

Seven exact region files, one explicit types shim and the wrapper form the
nine actual `-MD` dependency files. All nine complete bytes match the frozen
inputs. The resulting library has exactly these two public exports:

- `reference_linux_in_aton_v1(pointer, length)`
- `reference_linux_in_aton_observations_v1()`

It has no undefined imports. The C environment fixes signed plain char,
32-bit `unsigned int`, LP64 widths, little-endian byte order and
`CONFIG_ARCH_USE_BUILTIN_BSWAP=1`. Original function inlining is disabled.
The wrapper uses the real caller source storage and an actual volatile
per-call entry marker. Its getter's low word records entry 0 or 1; the high
word is fixed zero, not a measured warning counter. The wrapper and getter
are paired serially; no thread-safety result is claimed.

Bounded admission checks only the required-read path. A rejected call does
not enter the original C algorithm. Admitted calls invoke the original C
function and report its actual return. The comparison is against that real
return and the independent saved mathematical expectation, with full source
bytes and guards before and after.

## Actual native campaign

| Phase | HIA calls | C wrapper calls | Getter calls | Original C entries |
|---|---:|---:|---:|---:|
| Ordinary: 1,102 catalog + 3 shape | 1,105 | 1,105 | 1,105 | 1,087 |
| Geometry | 64 | 64 | 64 | 48 |
| Same-allocation continuation/repair | 4 | 4 | 4 | 3 |
| Protected children | 24 | 24 | 24 | 12 |
| Incorrect-template witnesses | 3 | 3 | 3 | 3 |
| Total | 1,200 | 1,200 | 1,200 | 1,153 |

Correct implementation calls total 1,197. Each call preserves the original
catalog order, labels, full raw u64 length, offset, complete resident root and
actual ABI arguments. Each HIA allocation and corresponding C allocation is
independent; both sides' complete guard regions are retained.

The campaign records 3,600 actual entry calls and 7,200 attempt/return events.
Its two caller updates are distinct non-target events. There are 2,394
independent guarded allocations. Repeated snapshots of the same two allocations
in the four-call repair sequence are not counted as new allocations.

The same-allocation sequence retains actual addresses and complete bytes
across calls, including a bounded refusal and later caller repair. The next
call begins from the previous observed state plus the explicit caller update.
A passed result is not inferred from the replacement input or from the model.

The 24 actual protected fork children comprise 12 admitted resident read-only
cases, six required-byte read-only refusals, two empty no-access probes and
four shape no-access probes. Two probes use null pointers. The campaign records
48 actual mappings and 196,608 accessible page bytes before and after.
Head and tail placements are recorded. Inaccessible guard bytes are not claimed
as read. Raw-ABI inaccessible probes are labeled separately from valid resident
owned views; no enormous `INT64_MAX` allocation is pretended.

The original sources contain no stores. Native evidence consists of complete
before/after roots, guards and page states, together with actual call returns.
It does not claim a per-instruction trace of machine loads or stores.

Three actual incorrect implementations were separately double-compiled,
admitted, loaded and called once:

| Variant | Deliberate defect |
|---|---|
| `newline-not-separator` | Drops the original newline separator behavior |
| `truncate-group-to-octet` | Masks each group before composition |
| `unsigned-plain-char` | Changes the signed-char promotion contract |

The full incorrect sources, both compilation outputs, gate evidence, loaded
text and observed discrepancies are retained. Their distinguishing calls are
not counted as correct implementation calls.

## Build and saved-replay evidence

The correct build is reused explicitly by the native campaign. The unchanged
policy applies to all four builds:

| Measurement | Bytes |
|---|---:|
| Body bound | 2,936 |
| Entry-inclusive bound | 2,944 |
| Policy requirement: `3 * (body + 8) + 4096` | 12,928 |
| Policy budget | 65,536 |

The completed four-build campaign made eight subject compiler invocations and
four core gate compiler invocations. R1's earlier single failed subject attempt
is retained separately and is not included in those successful-build counts.

| Completed phase | Actual process | Report bytes | Report SHA-256 |
|---|---|---:|---|
| Correct build | `1a2c4d7b9f7-49c7-1c529` | 7,916 | `12449d0eb71bada29e2ed9928e9edcfc5ab57b769ae95a833f13da9c4855197e` |
| Native campaign | `1a2c4db5da1-49c7-1c582` | 213,806 | `496db98b5e4bbefd6d99e4c051b2fe5219e34772e5c72f457870edd72b31d84e` |
| Sole public saved replay | `1a2c4e10c02-49c7-1c619` | 189,724 | `4e153b2926ef3286e8635440fc26c2d2e6a6f544e08d1ed18168730615175263` |

The native report binds 88 source inputs and 397 artifacts. The public saved
reader binds 515 input files, statically recomputes four saved builds and four
export paths, and rejects 159 altered records. It verifies recorded identity,
ordering, arguments, return values, source storage, same-allocation updates,
child outcomes and saved loaded text without loading a target library.

The execution guard allows only four exact decoder invocations with four paired
spawn observations. Four deliberately prohibited execution probes are rejected.
This is not a zero-subprocess claim: the four static decoder processes occurred.
New target children, target calls, original C/getter calls, compiler invocations
and library loads are all zero.

The public Make targets remain available for independently requested future
qualification. They are not run by the evidence retainer:

- `build-native-linux-in-aton-v1`
- `native-linux-in-aton-v1`, requiring an explicit frozen build report
- `verify-native-linux-in-aton-v1`, for the guarded saved-record reader

The retained original runs used `/usr/bin/python3.14`, with isolated
`-I -S -B` execution through the reviewed Make entry.

## Revision and process provenance

| Role | Actual published revision |
|---|---|
| R1 source history | `1ef759a5c5ca1184709bf79cd417bb8c37d4b401` |
| R2 source | `16cbef94e89c1f9c881dfe96dee2b122e1c0610a` |
| Unchanged original C implementation | `a355ed2c0f7ae75e21f5149b9721c44bd1938729` |
| R2 downstream native pins | `04670543f1cf2ab7b5317030ea6f7d5e587c75d8` |

The retained original process acquisitions contain exact request payloads,
start replies, authoritative terminals and complete bounded stdout/stderr reads
for the required stages. Original JSON text is preserved, including integers
above the JavaScript exact-number range; it is not parsed and reserialized as a
replacement for original evidence.

One auxiliary data writer, `1a2c4ce3895-49c7-1c3e5`, has a retained authoritative
exit-0 terminal but lacks complete original stream reads in the collected
documents. It is not a required qualification phase. This is an explicit
stream-retention gap, not an unknown terminal or a reconstructed successful
log. The retainer does not fabricate the absent streams.

The shared root process capture also contains the previously completed IPv4
archive-reader job `1a2c4e14953-49c7-1c62a`. Its exact complete original acquisition
was copied into the in_aton terminal-provenance directory: 23,734 bytes,
SHA-256 `9fdf58f25f01282d1cb5a0ef821bbd5d0f968cb8aa83df137800477ef50651f5`.
That reader is auxiliary provenance, not an in_aton qualification phase. It adds
no in_aton calls or replays. No reader was rerun to fill this association.

Protected fork children are bound by their native child journals and parent
wait observations. They are not merged into durable H process-launch counts.

## Retention format and bounded collection

`tools/retain_linux_in_aton_v1_evidence.py` is data-only. It imports no project
module. Its reviewed donor is the IPv4 retainer, 77,799 bytes,
SHA-256 `4c305b943922cd8290efe1665de34fb3af9efc32f8cd95dad72bf0164fa77230`.

The owned collection consists exactly of R1 source, R1 C preparation, R1 native,
R2 source, R2 native and the separate R2 native pin preparation workspaces.
The tool does not recursively collect the surrounding project directory.
It retains only explicitly referenced core/disjoint qualification files.
Exactly two older UUID files are admitted as inert synthetic fixtures:
`uuid-guid-v1/build-r1/report.json` and `uuid-guid-v1/build-r1/subject.so`.
No other UUID input is recursively bound or requalified. The R1 diagnostic report
also binds exactly two retained compiler-contract files in
`string-util-v1/compile-diagnostics-r1/`: `locked-generate_hia_selfhost.py`
(86,483 bytes, SHA-256 `3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0`)
and `locked-hia_selfhost_names.py` (45,863 bytes, SHA-256
`09f5f8c2f2ef8220622be4daf9d921a8ca8d6264bb7e3de62e4dc5697a96efb7`).
Only those exact files are admitted; their containing directory is not collected.

The retainer first creates a frozen read-only retention plan. Packaging consumes
that exact SHA-pinned plan and permits only explicitly named new review or
process-acquisition files. Every original is retained with its canonical
absolute-path label, complete bytes, SHA-256 and Git blob identity. Equal full
payloads are stored once. System prerequisites under `/usr` are identified
separately.

The public archive is deterministic USTAR inside XZ, split into ordered parts
of at most 5 MiB. `manifest.json` is the first archive member; its bytes equal
the external `retention-manifest.json`. Remaining members are `objects/<SHA256>`.
The standalone reader checks every part/member without extraction or execution.
Canonical path checks reject traversal and nonordinary archive members.

`process-observations.json.gz` is a lossless, zero-mtime gzip envelope containing
complete original UTF-8 acquisition strings and derived process linkage.
The original acquisition files are also individual archived payloads.
The format descriptor binds both compressed and uncompressed identities.

The collection's actual file counts, archive size, part identities and complete
member-read result are recorded by the generated retention summary after
approved packaging. They are not invented from this document. Neither planning,
packaging nor archive reading reruns source interpretation, compilation,
native qualification, a decoder or the public saved-record reader.
