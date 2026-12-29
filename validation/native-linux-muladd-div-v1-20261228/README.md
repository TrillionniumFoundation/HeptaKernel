# Lossless Git delivery of the retained archive

The complete retained archive is delivered as two ordered byte segments. An attempted single-blob upload exceeded the GitHub MCP request-body limit. The two files contain the original archive bytes without recompression or omission. The retained sources, native observations, saved replay results, retainer and archive member inventory are unchanged.

| File | Offset | Bytes | SHA256 |
| --- | ---: | ---: | --- |
| evidence.tar.xz.part-000 | 0 | 9,000,000 | c6eef586b589ea0f19962be96c3c1adcaa9724a54ac215d02e76d4dce0575061 |
| evidence.tar.xz.part-001 | 9,000,000 | 6,496,360 | ae80bf14e376516700eb231e96af76ad0d514647c6ebda4dc0a8a95feaf1f0b0 |

The reconstructed archive is exactly **15,496,360 bytes**, with SHA256 **c8c82f03a7b17da7cb2d87203fc413b9df749d52694f26ec73b1a5100f56588c** and Git blob identity **fd0f43db25015356b8f2faf668acefc22d11834a**. The parts manifest records the offsets, full identities and the original 7,077-byte README verbatim. It describes this transport envelope separately from the frozen qualification package.

From the repository root, reconstruct a new archive file and validate every segment and the complete result:

```sh
python3 -I -S -B - <<'PY'
from pathlib import Path
import hashlib
import json

directory = Path("validation/native-linux-muladd-div-v1-20261228")
manifest = json.loads((directory / "evidence.tar.xz.parts.json").read_text())
expected = [
    ("evidence.tar.xz.part-000", 0, 9000000),
    ("evidence.tar.xz.part-001", 9000000, 6496360),
]
assert len(manifest["parts"]) == len(expected)
pieces = []
for row, (filename, offset, size) in zip(manifest["parts"], expected):
    assert (row["filename"], row["offset"], row["bytes"]) == (filename, offset, size)
    raw = (directory / filename).read_bytes()
    assert len(raw) == size
    assert hashlib.sha256(raw).hexdigest() == row["sha256"]
    assert hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == row["git_blob"]
    pieces.append(raw)
archive = b"".join(pieces)
assert len(archive) == 15496360
assert hashlib.sha256(archive).hexdigest() == "c8c82f03a7b17da7cb2d87203fc413b9df749d52694f26ec73b1a5100f56588c"
assert hashlib.sha1(b"blob " + str(len(archive)).encode() + b"\0" + archive).hexdigest() == "fd0f43db25015356b8f2faf668acefc22d11834a"
with (directory / "evidence.tar.xz").open("xb") as output:
    output.write(archive)
print("Archive reconstructed and all byte identities verified.")
PY
```

Then the unchanged public retainer can inspect every retained member:

```sh
python3 -I -S -B tools/retain_linux_muladd_div_v1_evidence.py \
  --verify-archive validation/native-linux-muladd-div-v1-20261228/evidence.tar.xz \
  --expected-sha256 c8c82f03a7b17da7cb2d87203fc413b9df749d52694f26ec73b1a5100f56588c
```

These are byte reconstruction and saved archive inspection commands. They do not execute the native subjects, C reference, compiler or original proof gates. The original qualification README follows verbatim; its archive name denotes the reconstructed file.

---

# Native HIA generic LP64 multiply/add/divide evidence

Three scalar HIA exports reproduce the defined numerical behavior of the fixed Linux generic multiply-add-divide function and its divide/roundup macro adapters. All original raw u64 arguments remain in the saved journals. A zero divisor is refused before entering the original C function or evaluating the roundup adapter.

UINT64_MAX is shared by zero-divisor refusal, an accepted exact maximum, and accepted saturation. Admission is determined by d > 0 and the separately observed original-entry counter. The returned value alone cannot identify admission.

## Actual ordinary observations

Correct HIA calls: 9,813. Incorrect-implementation calls: 3. All HIA calls: 9,816. The separately recorded C wrapper and getter each have 9,816 calls. The wrapper/getter observations report 9,328 original-algorithm entries.

The complete attempt/return event count is 58,896. The 29,448 aggregate machine-entry count combines HIA, C-wrapper and getter operations; it is not an HIA-only count.

The getter's upper 32-bit word is observed as zero. This host wrapper has no WARN-request counter. Original report fields containing the legacy warning name remain byte preserved; the corrected scope and this package identify that field as the fixed upper word. No kernel warning delivery or concurrent counter safety is claimed.

## Original C and static qualification

All four complete original files at gregkh/linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d are retained: lib/math/div64.c and the linux/math64.h, vdso/math64.h and asm-generic/div64.h headers. The original C is included unchanged once. Ten explicitly locked shims and the wrapper complete the exact 15 compiler inputs. The actual -MD dependency file, compile command and streams, complete ELF, and loaded text are retained. The selected host is generic LP64 with native 128-bit integer support; no 32-bit or architecture-specific override qualification is inferred.

The correct implementation and three single-site incorrect variants retain full HIA sources, both compiler outputs, objects, admission evidence and complete libraries. The variants drop an addition carry, drop the division remainder carry, or omit the roundup addend. The unchanged author also has 20 source-only malformed-template refusals. Those source checks are separate from actual native observations.

| Export | Body bytes | Entry peak | Policy bytes | Limit |
| --- | ---: | ---: | ---: | ---: |
| native_linux_mul_u64_add_u64_div_u64_v1 | 2968 | 2976 | 13024 | 65536 |
| native_linux_mul_u64_u64_div_u64_roundup_v1 | 3768 | 3776 | 15424 | 65536 |
| native_linux_mul_u64_u64_div_u64_v1 | 3736 | 3744 | 15328 | 65536 |

Every retained variant preserves the original policy: three times the entry peak plus 4,096 bytes, with a 65,536-byte limit.

Producer and independent root saved replays each pass four static builds, twelve export paths, 70 malformed-record refusals and four execution blocking probes. They perform no new subject, wrapper, getter, compiler or library-load calls. The complete 74-file original qualification snapshot is retained.

## Earlier publication and failed attempts

The 22 original source-only files were already published at HeptaKernel commit 7bf635d2f0cf70bbdac3853049dfb46809346b84. That original event remains SOURCE_ONLY; this later native evidence has a separate publication identity. The original workspace is a fixed-input snapshot, not a complete Git clone.

Three failed clone attempts remain intact. The fixed input set grew through the original 41-file snapshot, the 49-file qualification expansion and the separate gate-source addition to 50 files. The first correct-build attempt had two actual subject compilations before failing on the absent gate source. The later successful build had two subject compilations and one gate compilation; the native campaign reuses that original successful build.

Two earlier public native-entry attempts failed before compiler or component execution: one during import after four snapshot inputs disappeared, and one during qualification after two shared compiler source files disappeared. The failed reports and complete original process streams remain separate. The four snapshot files were restored from the same fixed Git objects, and both shared compiler files were restored from the exact previously published reciprocal evidence archive. All 74 snapshot inputs and all 35 required shared inputs were checked afterward. No actor or cause is assigned to the disappearances. The complete recovery evidence and previous archive/manifest are retained.

The old harness and its original preflight are preserved. The reviewed revision changed only the inaccurate warning-counter scope label. All three historical identity fields explicitly bind the retained old bytes; they are not rewritten to claim equality with the new harness.

## Saved-reader correction and publication

Both first saved-replay attempts failed before completing malformed-record controls: the original reader passed Python sets to a JSON equality helper. The only source correction replaces set/set with sorted/sorted on that comparison line. Complete old and new sources, the single-line diff, the reproduced TypeError and 22 pure key-set equivalence checks remain in the archive.

The native campaign still binds the original 74 input files, including the old reader and original Make file. The corrected driver was added under a separate r2 filename in the same runtime snapshot and independently identified in both successful r2 reports. Every old input identity remained checked. No native call was repeated for this repair.

Publication maps the complete actually executed r2 bytes to the canonical reader filename in a separate staging directory. The canonical Make file is unchanged. The original runtime reader and reports remain historical evidence; they are not overwritten, and the final published reader is not claimed to have been an original native input.

## Retained bytes and reader

Archive SHA256: c8c82f03a7b17da7cb2d87203fc413b9df749d52694f26ec73b1a5100f56588c

Archive bytes: 15,496,360. Logical files: 457. Unique payloads: 250.

The content-addressed archive preserves complete original files, reports, journals, failed attempts, acquisitions and raw unsigned-integer text. Only explicitly named relative schema fields are resolved; generic relative identity paths remain refused. Historical external Git index observations remain metadata and are not silently read as current runtime inputs.

Run the public retainer with --verify-archive and --expected-sha256 to read and verify every archive member without extraction or relocation. This mode checks complete retained bytes; it does not rerun the native campaign, original C or proof gates. /usr tools remain explicit pinned system prerequisites.

Full Linux acceptance remains HOLD. This component does not establish default kernel adoption, guest execution, privileged memory operation, device integration or concurrent observation-counter safety.
