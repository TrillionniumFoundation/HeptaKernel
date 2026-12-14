# Callback-completion standalone promotion audit

This is a read-only audit of the ordinary callback-completion component qualified at
[`6e5de5476182f28f3dc0e12403233e09acdf5975`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/6e5de5476182f28f3dc0e12403233e09acdf5975),
against main [`8dc5eecc0512fbf21216704b873eb7ad49f18e7c`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/8dc5eecc0512fbf21216704b873eb7ad49f18e7c).
It changes no source, test, workflow, permission, or Git ref and executes no repository code.
The component remains an ordinary host-qualified library. Main's default runtime remains the
87-object integration; this audit does not qualify a callback return in that runtime.

## Original execution and independently read artifact

[Run 49280465069 / job 151621639357](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49280465069/job/151621639357)
completed successfully at the exact source above. Its existing ordinary host evidence is
[`bf154ba95c5f19707c69a27698372d06356278b1`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/bf154ba95c5f19707c69a27698372d06356278b1).
The successful original campaign made 1,216 unmodified coordinator calls and 32 separately
compiled normal-return control calls, for 1,248 total coordinator calls. These historical
calls are not counted again by the audit.

The complete ZIP for artifact **16751148832** was downloaded into memory and verified:

- Name: `native-callback-finish-6e5de5476182f28f3dc0e12403233e09acdf5975`.
- Bytes: **16,924,961**.
- SHA-256: `f91724b9279c154d5f0885277ec32ac119d4b2e98a464b9a723762a6dddbbd94`.
- Unique ZIP member names: **3,374**.

Only two existing JSON members were read. Each member's full bytes were hashed before parsing.

| Member | Bytes | SHA-256 |
| --- | ---: | --- |
| `build/callback-finish-host/report.json` | 746,025 | `5dac968c6a8d7e521a74ed84bf2c6b293ebe0c16551b4fce58212b39d2b7b6c5` |
| `build/callback-finish-native/report.json` | 53,321 | `a9682be74a4f7367f6f9c7bb2d62553b3498d034fb5320d1aae96a4ad1c7887c` |

The ZIP was not written to disk, and no archive member, ELF, host test, or repository module
was executed. The signed download URL is not retained. The source-input dictionaries extracted
from these original reports are preserved in [artifact-readback.json](artifact-readback.json);
the complete original JSON members remain in the verified Actions artifact.

## Exact input closure

The host report records **168 source inputs**, comprising 143 Python files and 25 other files.
All 168 source files were read from pinned GitHub source content and checked against the
original report's exact byte count and SHA-256.

| Recorded closure | Inputs | Existing main inputs with identical Git blobs | New component inputs | Changed existing inputs |
| --- | ---: | ---: | ---: | ---: |
| Ordinary host | 168 | 163 | 5 | 0 |
| Native component builder | 166 | 163 | 3 | 0 |

The three new native inputs are the HIA source, ABI, and component builder. The host also
records its own test and component documentation. The sixth component file is the standalone
workflow; it is independently pinned by Git blob and is copied unchanged.

The 17 paths changed by main's `6640d6b2 → 8dc5eecc` header-repair and historical-baseline
evidence commit do not intersect either recorded source-input inventory. In particular,
`tools/build_disk_init_runtime.py` and `tests/test_disk_init_runtime_disassembly.py`
are not inputs to this standalone component. No earlier main dependency must be replaced
with the older component branch's whole-runtime implementation.

The four compact Python additions are not referenced by any of the 143 recorded Python
inputs. The source-path closure's `compatibility/*toolchain-lock.json` glob is not recursive:
the same **16** flat lock files match, with identical blobs at both commits. The new nested
`compatibility/hia-compact/toolchain-lock.json` does not match. The other newly added Python
modules were likewise checked for references from the recorded inputs. Dynamic overlay
loader paths and all recorded original compiler inputs remain unchanged.

[dependency-comparison.json](dependency-comparison.json) retains every observed input,
both pinned Git identities, the source byte/hash verification, the main header-change
intersection, and the added-module/flat-lock checks. These are static custody checks;
they do not claim that the assembled main revision has reproduced the host execution.

## Minimal promotion and documentation identity

[overlay.json](overlay.json) lists **15 paths with exact blobs**: six standalone component
files plus the nine existing original-evidence files. All 15 paths are absent from main
`8dc5eecc`, so this overlay overwrites no existing main file. This audit's own five
JSON/Markdown files can be added alongside them.

The component workflow already has main and `codex/hia-callback-finish-*` push triggers,
pull-request and manual triggers, read-only contents permission, a 30-minute job budget,
and its own ref-based concurrency group. Its exact source blob can be retained without
changing commands, checks, gates, or artifact retention.

The observed-result section in the component documentation is an explicit historical update:

| Documentation identity | Bytes | SHA-256 |
| --- | ---: | --- |
| Exact input at the successful source | 7,848 | `338ea97340e10272cc0b05fdb70674332423ecd55444d32aedd5ce0764072319` |
| Observed-result append in evidence commit | 9,777 | `1bc43285f2184c3d8d6a893011cc0d8dbe03852af6ac329e6e7ff26b1d20512f` |

The original document is an exact prefix of the observed version; 1,929 bytes are appended.
Because the host records its documentation in `source_inputs`, this is **one changed host
input identity** in the proposed overlay. The 166 native builder inputs remain unchanged.
The historical PASS remains attributed to source `6e5de547` and its original document hash.
A later main execution must publish its own complete receipt.

Copying the complete tested branch tree would be unsafe: it differs at **53 existing main
paths** and lacks **118 main-only paths**. Those differences include main's runtime assembly,
runtime builder, Make targets, qualification tests, unrelated workflow concurrency, and
newer component/evidence files. This audit recommends only the enumerated standalone overlay;
it does not merge the old runtime ancestry.

## Qualification boundary

The original standalone graph is one object, one ABI record, and zero relocations.
Its unchanged stack policy requires `3 * 2240 + 4096 = 10816 <= 65536`.
This is not a syscall-entry, callback-return, nested-fault, or whole-runtime stack proof.

The observed host campaign checks terminal state on owned buffers. It does not establish
intermediate publication order or that the opaque frame-address scalar equals the actual
root. Actual architectural syscall returns, privileged host executions, and guest executions
are zero. Architectural return, syscall-stack, and runtime qualification remain false.
Full Linux acceptance remains **HOLD**.
