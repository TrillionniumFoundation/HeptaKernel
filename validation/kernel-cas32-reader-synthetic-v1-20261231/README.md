# CAS32 observer data reader: synthetic qualification only

This capsule qualifies the persisted-data reader against generated records. It
does not contain a CAS32 native execution result. The actual counts for this
capsule are **0 HIA compilations, 0 C compilations, 0 observer executions, 0
subject calls and 0 guest executions**.

The reusable component is `tests/read_kernel_cas32_native_v1.py`. Its fixed
observer input is Git blob `856fdf19bc50826ecb238931276b53ec974d09a5`,
18,014 bytes, SHA256
`d54e481d5dcbe7cd74f59cd965f89b8f13b5c9ffbf72683edc79378ae2eb5fb5`.
The observer was read as text; it was not compiled, linked or executed by this
reader task. A separate provider must bind the observer source, subject object,
linked executable, commands and original process outcome.

## Reader contract

The reader uses explicit checks and rejects optimized Python before output
creation. It opens ordinary, single-link files without following a final
symlink, records their identities, checks that reads have stable extent and
identity, and requires the exact flat artifact set. Raw stdout and stderr,
and the reader output, must be separate paths outside that artifact directory.

The Python APIs are:

```python
verify(artifact_dir, stdout_path, stderr_path, returncode) -> dict
verify_control(artifact_dir, stdout_path, stderr_path, returncode, control_name) -> dict
```

The command line is:

```sh
python3 -I -S -B tests/read_kernel_cas32_native_v1.py \
  --artifacts /absolute/observer-artifacts \
  --stdout /absolute/process.stdout \
  --stderr /absolute/process.stderr \
  --returncode 0 \
  --output /absolute/new-reader-report.json
```

For a known negative control, use its original process return code `1` and add
`--expected-control missing-zero-extension` or
`--expected-control missing-alignment-guard`. Successful validation of that
recorded failure gives reader status `CONTROL_REJECTED_PASS` and reader exit
code `0`; the observed subject status stays `FAIL`. A rejected or incomplete
record gives reader exit code `1`. Existing output files are refused.

The correct-data checks cover the exact 336-case sequential matrix, all 16-digit
wire values, zero extension, original and final complete pages, both interior
word offsets and the page-ending word. The three misaligned records must show
SIGILL, an untouched complete page, an unwritten result note and no returned
subject call.

Each parallel return is independently read from a 40-byte, five-word little
endian record. The reader checks contiguous per-thread indices, thread-tagged
high wire bits, desired = expected + 1 modulo 32 bits, retry expected chains,
zero-extended observed values, each caller's possible progress domain and
strictly advancing failed observations. Per-thread success and failure counts
come from these records. Across all four threads, successful old values must
cover the 4,096 wrapping increments exactly once. The final complete page is
checked independently. Declared thread and summary counts are compared only
after these checks; contention-dependent return totals are not hardcoded.

The missing-zero-extension control must first fail at sequential case 5,
after exactly six returns, with the precise unchanged-high-half observation.
The missing-alignment-guard control must complete all 336 sequential cases,
then return once at offset 65 and change only the intended four bytes. Its
precise first failure therefore represents 337 returns. These rules validate
recorded behavior; they do not certify that a proposed machine-code mutation
was actually used.

## Actual pure-data result

One data-only Python campaign completed with exit 0 and empty stderr:

- 3 accepted fixtures: correct data, missing zero extension and missing
  alignment guard.
- 21 rejected mutations, including full-page neighboring writes, summary count
  changes, wire high bits, retry chains, failed-old domains, duplicate
  successful old values, truncated binary records, unexpected files and
  process-stream differences.
- 2 optimized-Python entry refusals, under `-O` and `-OO`, with no reader
  output file created.

The generated correct fixture represents 12,623 returns. The two generated
control fixtures represent 6 and 337 returns. **None of these represented
returns is an actual subject call.** The fixture directories contain 694, 14
and 677 exact observer-protocol files respectively. The data generator's
recorded absolute paths are preserved; it is an experimental snapshot, not a
new native runner.

`synthetic-report.json` and the original process streams contain the actual
reader-test outcome. `archive-readback.json` records the independent archive
readback: 1,416 members, including 1,406 files; every stored mode and file hash
matched; the XZ stream ended without unused bytes, and the tar ended in zero
padding. The archive includes the exact reader, observer reference, generator,
all generated fixtures, checks, guard streams and original campaign streams.

## Encoding and restoration

The Git blob-text connector declined binary readback with its documented
UTF-8 requirement. The original errors are preserved in `git-transport.json`.
The publication therefore stores each binary payload once as canonical base64
text, allowing a complete Git text readback. The binary Git creation SHA is
retained as an identity; the raw binary blob is not a second published payload.

Decode the two payloads as data:

```python
import base64, hashlib, json, lzma
from pathlib import Path

def require_sha(raw, expected):
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("Payload identity mismatch")

root = Path("validation/kernel-cas32-reader-synthetic-v1-20261231")
archive = base64.b64decode(
    (root / "synthetic-data.tar.xz.base64").read_bytes().strip(), validate=True)
require_sha(archive,
    "d28fab30fe56d078f2687d58ac2c37e62aacea3d79bd1d76e300338cf66dc41b")
index_xz = base64.b64decode(
    (root / "synthetic-data.index.json.xz.base64").read_bytes().strip(), validate=True)
require_sha(index_xz,
    "9ddbe29f2998cea8a2bce52dfee88137c967b84bfb848fceedac805d5d079203")
index_raw = lzma.decompress(index_xz)
require_sha(index_raw,
    "310d5988f1a41698c36ceea3df6ecfea1da6aec50f9ab1a7b1ea68758c26e7d3")
index = json.loads(index_raw)
```

These snippets only decode data. They neither extract files nor invoke an
observer. The component provider retains responsibility for native execution
custody and must run a separate, actually linked subject campaign before
assigning native CAS32 qualification. Whole-kernel, LKMM, device-memory and
runtime-integration acceptance remain outside this reader result.
