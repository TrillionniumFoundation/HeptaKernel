# Six frozen UCS-2 helpers: native and audited saved-replay PASS

The existing `linux_ucs2_v1` and `linux_ucs2_compare_v1` sources now have a fresh
native qualification against six unchanged definitions from pinned Linux
commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The HIA sources, authors, ABI
documents, source locks and earlier source-only observations remain unchanged.
The delivery adds the native/reference transport, independent cases, replay
audit, workflow, documentation and the actual evidence below.

This closes the native qualification gap for these six bounded library
functions. It does not integrate a default kernel route, execute firmware
consumers or guests, implement `ucs2_strscpy`, or close full Linux acceptance.
Full Linux acceptance remains **HOLD**.

## Actual execution results

| Boundary | Retained result |
| --- | --- |
| HIA builds | Two correct modules and six declared incorrect variants; each object compiled twice with identical bytes |
| Compiler and admission calls | 24 HIA compiler processes and eight native prelink gate calls |
| Stack reconstruction | All 24 exported variant-entry graphs PASS under the unchanged 65,536-byte policy |
| Ordinary native process | 5,368 HIA entry calls and 5,089 original-C entry calls |
| Protected native child | 34 HIA entry calls and 19 original-C entry calls, normal exit with readonly source mappings and inaccessible end pages |
| Total native observation | **5,402 HIA attempts, returns and complete observations; 5,108 original-C calls** |
| Actual shared HIA backing | 237 alias calls; 81 reference comparisons explicitly use separate aligned C projections |
| Persistent native allocations | Sixteen calls across two sequences, retaining physical roots and explicit caller updates |
| Incorrect native variants | All six declared counterexamples observed and distinguished from the correct model/reference |
| Subject library loads | Eight libraries in the ordinary process and two correct libraries in the protected child |
| Original-C library builds/loads | Two identical final compiler outputs; one sealed reference load in each native process |
| Saved observations | All 5,402 HIA and 5,108 original-C observations replayed successfully |
| Replay execution audit | Exactly 24 admitted static objdump attempts, zero rejected attempts; completed and inactive audit scope |
| New execution during replay | Zero native/C calls, compiler invocations, library loads or guests |

The HIA total includes six calls to incorrect variants. Calls are FFI export
entries; internal function calls are not separately counted. Prelink gate calls
are separate from subject entry calls. The final C build is retained under
`native/linux-reference/`; preliminary reference builds `r1` and `r2` are not
used as final proof and are not included in this archive.

| HIA export | Observed entry calls | Correct-module required stack bytes |
| --- | ---: | ---: |
| `native_linux_ucs2_strnlen_v1` | 661 | 12,832 |
| `native_linux_ucs2_strlen_v1` | 282 | 12,736 |
| `native_linux_ucs2_strsize_v1` | 388 | 13,168 |
| `native_linux_ucs2_utf8size_v1` | 296 | 10,672 |
| `native_linux_ucs2_as_utf8_v1` | 1,567 | 21,280 |
| `native_linux_ucs2_strncmp_v1` | 2,208 | 14,992 |

The maximum requirement is 21,280 bytes, leaving 44,256 bytes under the existing
policy. This is a proof for these closed native libraries, not a new stack proof
for their future composition into a kernel image.

## What the observations establish

The campaign includes both original source catalogs, sixteen original alias
literals, 220 additional alias cases, seven resident range cases, both original
persistent sequences, six native incorrect witnesses and 34 protected probes.
The range cases include all 65,535 nonzero unsigned16 values in actual resident
workloads. The two independent models agree on each executed case.

Every HIA and C call retains complete before/after backing allocations, guards,
logical view geometry, actual argument words, paired attempt/return events and
the observed result. The subject/reference libraries are copied to fully sealed
memfds. Complete original-file, sealed-file and loaded-text equality is checked
before and after each call. The final original-C shared object is 13,584 bytes,
SHA-256 `a9ee42a2a4ba6af2527e2af1caf70c12984b955933664a3d8522eb03e550e70c`;
its six function bodies are exact pinned regions, with no undefined symbols or
needed libraries.

Readonly HIA aliases share one real physical root while retaining independent
logical lengths. Equal-parity offsets preserve that topology in a separate
aligned C allocation. Opposite-parity offsets cannot both be aligned in one
allocation, so those 81 C calls use explicitly identified aligned disjoint
projections of the same input bytes. They establish reference functional values,
not original-C execution of an unaligned alias topology.

The protected child supplies bounded memory evidence for no-access metadata
refusals, exact exhaustion, missing required units, conversion pre-scan before
writes, whole-unit capacity, NUL behavior, full-u64 counts and logical alias
ends. It does not instrument every native load's order or count. The conversion
index wrap beyond unsigned32 remains a symbolic witness from the prior source
work; no resident native allocation of that size is claimed.

## Replay and independent preflight

Saved replay binds the campaign's exact build/reference identities to both
native parts, checks the complete 82-file source closure, reconstructs every
stack graph, replays full buffers and persistent allocations, and consumes the
complete paired event journal without missing or trailing entries. Seven
in-memory observation corruptions are rejected: return, readonly source byte,
destination guard, alias pointer, high count bits, original-C sign extension and
loaded-text identity. These are replay controls, separate from the six compiled
incorrect HIA variants.

The replay guard permits only the unchanged original stack decoder's exact
objdump command over complete text from the eight bound libraries. It rejects
other process/library execution; the loader and native-entry wrappers also
check the active guard. The final audit journal records 24 allowed static
decoder attempts and no rejections. Its zero-new-execution result is enforced
by this reviewed replay path, not a general sandbox for hostile Python code.

The retained independent preflight contains five passing model tests and six
passing audit tests. The audit tests include one actual static decode, eight
attempts rejected before target execution, and one explicitly labeled synthetic
ctypes-call audit event among those rejections. The exact completed audit-test
terminal output was retained from its tool session; tests were not rerun merely
to produce the archive.

## Complete evidence retention

`raw-evidence.tar.xz` contains **585 regular-file members**, **36,070,559 logical
bytes**, and is **4,029,256 bytes** compressed. Its SHA-256 is:

```text
b3feaceb1fe5e14b369cc8ef22b32e0595b7e8fec8aebff94e5500980cf90f1c
```

`manifest.json` records every member's byte count, SHA-256 and exact POSIX mode.
The packer reopened the completed archive, rejected duplicate/nonregular
members, and compared every decompressed byte and mode with its retained input.
`receipt.json` records complete qualification totals, source/build identities,
stack bounds, scope limits and the nine delivery files.

The archive retains all build, native and replay outputs; every final original-C
build input/output; all raw C/HIA memory and call observations; the complete
replay audit; both independent preflight receipts; all 82 bound sources; nine
delivery files; all 44 ordinary-tool restoration files and their receipt; and
the exact packer. It also includes the original 455-member public compiler
capsule and manifest from
`validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3/`, capsule
SHA-256 `faf093165af02a21ce29f470d46b380524b9061fc732108fa69f384a5ce13d5f`.

| Saved report | SHA-256 |
| --- | --- |
| `build/report.json` | `72357c0a3703933329202925d1e5666b18e15d873bbec4240fab386f07c41ca1` |
| `native/report.json` | `e321031733a4a665971b467760759a4844c99bf6410c12e040f4797f4b843f09` |
| `replay/report.json` | `cfef94e718d53bdf27af2e77f8daa3bb603b28533c0eb3e60275231ab081920e` |

This archive retains the complete recorded observations. It is **not a tested
self-contained restoration package**: saved verifiers bind the original
absolute repository/artifact/compiler paths, and the host Python runtime,
GNU compiler/linker/decoder and their shared dependencies remain external.
Their identities are recorded in the reports. Fresh-location restoration and
relocated replay have not been run. Packaging and member readback performed no
new compiler, subject, original-C or guest executions.

Reproduction uses `.github/workflows/native-linux-ucs2-v1.yml` and
`tests/test_linux_ucs2_v1_native.py` with its `--build`, `--run` and `--replay`
modes. The detailed boundary is documented in
`docs/native-linux-ucs2-v1-native-qualification.md`. A later remote CI result
must be cited separately; this local qualification does not claim that remote
CI has already completed.
