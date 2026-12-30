# Bounded Linux in4_pton: completed ordinary native qualification

The HIA adapter has completed ordinary native comparison with the fixed Linux original, three deliberately incorrect implementation controls, protected-memory observations, and one independent public saved replay. Default runtime adoption remains **false** and full Linux acceptance remains **HOLD**. This work does not execute a guest, a network stack, a kernel consumer or a physical-memory transition.

The historical source-only document and every one of the original 94 qualification inputs remain unchanged. This separate document records the later native result; source-only fields in the frozen ABI and original preparation reports retain their original meaning.

## Fixed implementation and interface

The Linux reference is gregkh/linux commit
[7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).
The target function is
[in4_pton in net/core/utils.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/net/core/utils.c),
with its exact original classifier and supporting string/hex operations. The complete parent sources and headers, region byte ranges and Git identities are retained under
[the source lock](../compatibility/native-linux-in4-pton-v1-linux-source-lock.json) and
[the host-reference lock](../compatibility/native-linux-in4-pton-v1-host-reference-lock.json).

The sole HIA export is:

```text
native_linux_in4_pton_v1(source: readbuf, result: mutbuf,
                        srclen: u64, delimiter: u64) -> u64
```

The independent [ABI](../compatibility/native-linux-in4-pton-v1-abi.json) declares parameter codes `[6, 7, 1, 1]`, effects `14`, and six physical words: source address/extent, result address/extent, raw source-length word and raw delimiter word. The source and result are stable, fully resident, physically disjoint owned views; the result is exclusive.

| Field | Contract |
|---|---|
| Source extent | Between zero and `INT32_MAX`, inclusive |
| Result extent | Exactly 12 bytes |
| Scalar encoding | Full u64 canonical sign extensions of signed 32-bit integers |
| Success return | `1` |
| Original parse-failure return | `0` |
| Bounded or integer refusal | `18446744073709551360`, the u64 encoding of `-256` |

Canonical scalar encodings are `0` through `2147483647`, or `18446744071562067968` through `18446744073709551615`. Other full-width patterns are rejected before data access. The adapter does not silently take the low 32 bits.

| Result byte range | On original success | On original parse failure | On bounded refusal |
|---|---|---|---|
| `0..3` | Four network-order IPv4 octets | Existing four bytes preserved | Existing bytes preserved |
| `4..11` | Actual end offset, little-endian u64 | Actual end offset, little-endian u64 | Existing bytes preserved |

Ordinary parsing failure and bounded refusal therefore have different observable effects. Both paths retain their distinct status, packet bytes and original-entry count in the native journal.

### Required-read order and delimiters

Shape and canonical-integer admission precede all source/result accesses. For **every negative** `srclen`, including values other than `-1`, the source must contain a resident first NUL before parsing; this preserves the original `strlen` step. For nonnegative `srclen`, the parser uses a virtual NUL at that count. Each earlier required source read is checked against the actual view. A count larger than the view can be admitted when an earlier parse decision means no missing byte is needed. A zero count reads no source byte, still enters the original algorithm after admission, and publishes its end result.

The original signed-plain-char delimiter behavior is preserved. NUL and an exact promoted signed-char delimiter match have priority. Colon can terminate a nonempty fourth group even when a different delimiter was requested. Dot separates groups unless dot itself is the delimiter. ASCII hex letters are invalid IPv4 decimal digits, including with delimiter `-1`; other unrecognized bytes terminate only with delimiter `-1`. Thus the byte `0xfe` matches delimiter `-2`, not positive `254`.

Leading zeros, missing groups, overflow at the first offending decimal digit, fourth-group separators, initial/embedded NUL, and early decisions retain their original end offsets. An unavailable required read produces bounded refusal and publishes none of the packet.

## Independent original-C reference

The C wrapper first establishes that the exact reads required by the original are available. It then calls the original with the actual source and destination roots. Admission supplies no replacement return value, IPv4 octets or end offset.

The wrapper observes the original end pointer through a local pointer and publishes the actual post-call value as an offset. Its initialized opaque pointer is derived from the prior packet end and source address; it is never dereferenced. Conversion uses unsigned integer address subtraction rather than C pointer subtraction between unrelated objects. This is qualified for the explicitly fixed flat pointer/integer representation; width assertions alone are not a portable proof of every possible C implementation.

The compiler profile fixes GNU11, LP64, 32-bit `int`, eight-bit signed plain `char`, two's-complement signed arithmetic under `-fwrapv`, and the frozen flags in the host lock. The saved compile command, actual compiler identity and actual dependency file are retained. The qualifier did not relax the no-undefined-symbol gate.

The following **unchanged exact regions** were compiled:

| Complete original parent | Region | Byte offset | Byte length |
|---|---|---:|---:|
| `net/core/utils.c` | `IN6PTON` macro block | 1543 | 445 |
| `net/core/utils.c` | `xdigit2bin` | 1989 | 368 |
| `net/core/utils.c` | `in4_pton` | 2885 | 860 |
| `lib/hexdump.c` | `hex_to_bin` | 1653 | 226 |
| `lib/string.c` | `strlen` | 8748 | 117 |
| `lib/string.c` | `memcpy` | 13170 | 150 |

The corresponding four public declarations are exact slices of retained original headers. The actual `-MD` dependency set is **12 files**: one wrapper, five explicit headers and six region files. The planned literal include graph has 13 edges. Six complete original parent files are retained as provenance; no whole original translation unit or public header was compiled. The original `inet4_pton` consumer was not executed.

The linked C library exposes exactly:

```text
reference_linux_in4_pton_v1
reference_linux_in4_pton_observations_v1
```

It has zero undefined imports. Before and after qualification, its complete loaded `.text` bytes were compared with the saved ELF. The same complete-text binding applies to the correct HIA and each wrong implementation.

The observation getter's low word is an actual volatile u32 top-level original-entry counter. Every wrapper resets it and increments immediately before calling original `in4_pton`; each wrapper call is followed serially by its getter. The upper word is fixed zero and is not a warning counter. No concurrent-counter guarantee is claimed.

## Historical source and synthetic stages

The original source campaign performed **1,100 interpreted HIA source calls**: 1,076 ordinary, 17 logical shape refusals, four reuse calls and three wrong-template witnesses. It recorded **19,303 virtual source accesses**, two caller updates and eight literal checks. Complete roots and ordered virtual accesses are retained in its original journal. It did not measure a machine stack or execute HIA/C native code.

The later pure synthetic harness preflight verified **431 deliberately malformed record refusals** and the proposed ordinary/raw-shape/geometry/reuse/protected schedule. It made zero target, C, compiler, decoder, library-load, mapping or child-process calls. Its protected records were synthetic specifications at that stage.

The synthetic ELF parser examples used exactly two inert historical UUID files: `uuid-guid-v1/build-r1/report.json` and `uuid-guid-v1/build-r1/subject.so`. Neither the UUID target nor the older qualification was rerun. The retention tool records these two files explicitly and does not collect the entire UUID workspace.

These source and synthetic counts are separate from the actual native counts below.

## Actual native campaign

The correct build was produced once by the root agent and explicitly reused by the native campaign. Each of the three frozen incorrect source variants was independently compiled twice, admitted through the original prelink/ABI/ELF/stack checks, loaded and invoked once with a distinguishing witness. No author or source-interpreter rerun was substituted for those actual machine observations.

| Actual call category | HIA calls | C-wrapper calls | Getter calls |
|---|---:|---:|---:|
| Fixed ordinary catalog | 1,076 | 1,076 | 1,076 |
| Separately labeled raw shape/integer probes | 17 | 17 | 17 |
| Fully resident alignment geometry | 64 | 64 | 64 |
| Same-allocation reuse | 8 | 8 | 8 |
| Protected-child calls | 33 | 33 | 33 |
| Incorrect implementations | 3 | 3 | 3 |
| **Total** | **1,201** | **1,201** | **1,201** |

There were **1,198 correct HIA calls**, plus three incorrect-template calls. The actual wrapper getter observed **1,142 original algorithm entries**. Entry counts derive from the observed admission/call path, not from success or failure return values. The upper-word sum was zero.

There are **3,603 actual native entry calls** across HIA/wrapper/getter, **7,206 attempt/return events**, and **two caller-update events**. Caller updates are not extra target calls. The campaign retained **4,780 actual allocations**, **94 original source inputs** and **489 native artifacts**.

Both roots' full resident bytes, prefix/suffix guards, addresses, offsets, alignments and raw ABI lengths are retained before and after each call. HIA and C use separate disjoint allocations. All eight byte alignments are represented. Impossible-length and noncanonical-integer raw probes are labeled separately; they are not described as fully resident accepted views.

Two same-allocation sequences account for eight reuse calls and two explicit caller updates. The recorded after-state must equal the next before-state except for the exact recorded caller mutation. Addresses and enclosing allocations remain stable. These observations distinguish prior packet preservation, ordinary failure publication, subsequent acceptance and caller repair.

### Protected memory

There were **33 actual protected-child invocations**, with **132 mappings**. Each child outcome, original stdout/stderr, event journal, mapping/protection operation and accessible page snapshot remains bound to the original report. The suite observed 540,672 accessible bytes before and after calls, with eight head-placement and 124 tail-placement observations.

| Protected category | Actual calls |
|---|---:|
| Integer admission with no data access | 8 |
| Shape admission with no data access | 9 |
| Empty root where a read is required | 1 |
| Zero explicit source length | 2 |
| Readonly required-read refusal | 2 |
| Resident explicit-length success | 4 |
| Resident negative-length admission | 3 |
| Resident ordinary parse failure | 2 |
| Resident signed-delimiter behavior | 2 |
| **Total** | **33** |

Thirteen protected cases entered original `in4_pton`. The suite did not claim to read inaccessible guard bytes, and the children reused previously loaded target libraries. These are ordinary owned host-page tests. Final byte snapshots and page faults do not constitute an instruction-by-instruction native memory trace.

### Incorrect implementations and stack policy

The actual wrong variants were `octet-limit-256`, `colon-not-terminator` and `skip-failed-end`. Their complete source, two compile results, logs, gate output, ELF, loaded text and witness observations are retained. Each produces the expected distinguishing discrepancy from the independent model and original C; a wrong implementation is not recorded as a successful parser implementation.

All four HIA builds retained the original **65,536-byte policy limit**. Each sole export has a measured static body bound of **5,464 bytes**, entry-inclusive peak of **5,472 bytes**, and unchanged policy requirement:

```text
3 × (5,464 + 8) + 4,096 = 20,512 bytes
```

Across the four builds there were eight subject-compiler invocations and four gate-compiler invocations. The static proof covers the bounded parser's qualified ordinary linked graph. It does not establish the stack of a new kernel caller or a guest entry chain.

## Sole public saved replay

One independent root public saved replay completed. There was no additional producer replay. It read **613 identity-bound inputs**, recomputed four original static builds and four export paths, and rejected **431 actually modified malformed records**.

The replay also observed four allowed static decoder processes, four paired `posix_spawn` records and four blocked execution probes. New HIA calls, C-wrapper calls, getter calls, compiler calls, target-library loads and target child processes were all zero. Decoder subprocesses are reported separately from target child processes.

The native journals retain complete exact integers and original bytes; the saved verifier binds case order, scalars, declared lengths, source/result roots, guard bytes, caller updates, real original-entry counts, loaded code and actual build identities. Its successful completion is retained as an original observation. The data-only retainer does not run it again.

## Exact completed records

All paths in this table are relative to the isolated `in4-pton-v1-native-r1` work directory.

| Stage | Original job | Retained report | Bytes | SHA-256 |
|---|---|---|---:|---|
| Correct build | `1a2c473f01a-49c7-1b9a8` | `build-r1/report.json` | 7,983 | `c171ee20f4603c095a56ad42e8f26e5c304493284aa9f453428043cf2ddfc58b` |
| Native campaign | `1a2c4762aa0-49c7-1b9dc` | `native-r1/report.json` | 257,508 | `f700e1ef86cb1ccc493524396e63eca947ecf26879910e3a0390dacee56ef0d5` |
| Root saved replay | `1a2c47919ec-49c7-1ba35` | `root-saved-replay-r1/report.json` | 223,327 | `49c9fa30111e594c3761985db1b3d2e10cc15eaad62e3925be77df6a2d372096` |

`terminal-provenance/root-build-native-public-replay-r1.json` retains the three real requests, launches, authoritative exit-zero terminal states and complete original stdout/stderr. The complete native/replay report-read acquisitions are separate files. No process outcome is inferred from the presence of a report.

The earlier published source, C fixture and harness revisions are respectively:

- `1eb1c6783de4d11e9b36ad4ed654dc8b4b861f20`
- `0ec2cdf1f7d72ac3d4a94e7c4a69bf2789e0bb5a`
- `dad3b2c8c6bfe983e49cd64578aad9a82c3ceb4a`

Their original publication requests and readbacks are retained. This retainer does not itself query or update Git refs.

## Retention and remaining scope

[The data-only retainer](../tools/retain_linux_in4_pton_v1_evidence.py) derives from the published token retainer, SHA-256 `b3a5c0aa1782df6f20b034eb03aa001ef9768aa7578388353f5a5e0376e694f5`. Its strict JSON, canonical path/regular-file checks, complete identity binding, stream assembly, frozen-plan restoration and full-member archive reader remain separately auditable. Module-specific report pins, count assertions, source inventory and this prose are new.

The collector covers the three explicit IPv4 source/C/native workspaces. It reads external core/disjoint prerequisites only by declared actual file identities, the two exact inert UUID files, and the one exact historical C-checker origin named by the host lock. Copied older donor inventories remain historical byte evidence; they do not authorize recursively collecting old workspaces. Required `/usr` binaries are listed as system prerequisites, not falsely claimed to be archived.

The original preparation-only `rg` request returned `launch_unknown` for job `1a2c48f0de7-49c7-1bd1b`. Its later status/read requests failed without an authoritative terminal result. Two subsequent independent file-search requests timed out without search IDs. These real requests/errors are retained in `retainer-discovery-acquisition-r1.json`; the unknown job remains outside REQUIRED qualification phases. A separate completed ordinary filesystem intake records what it actually read and does not change the unknown process's status.

Packaging consumes a reviewed exact plan; it does not rerun the source interpreter, compiler, target, saved verifier or static decoder. Complete originals are stored as content-addressed archive payloads with absolute-path labels. Process acquisitions are retained verbatim and also delivered in lossless gzip, preserving integer lexemes. Archive parts are at most 5 MiB, with full ordering/size/SHA identities. The standalone reader reads every member and extracts nothing.

A package or archive-reader outcome is reported only after it actually completes. This document records completed native qualification while the separate package stage remains governed by its own original receipts.

Current limitations remain explicit: stable resident disjoint views, the declared signed-int and flat-pointer host profile, a single bounded parser export, and ordinary host execution. No default runtime integration, full Linux conformance, original kernel consumer execution, guest execution or new caller-stack qualification is claimed.
