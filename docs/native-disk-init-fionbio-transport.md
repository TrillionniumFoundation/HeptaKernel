# FIONBIO callback transport

The candidate `arch/x86_64/disk_init_fionbio_boot.S` adds the HIA FIONBIO
provider between the existing NONBLOCK begin hook and the original usercopy
frame provider. The candidate is separate from the default boot source.

## Call sequence

The original full-width NONBLOCK begin result is checked first. Any nonzero
result follows the original fatal path. A successful begin supplies the live
160-byte capture, the 4096-byte legacy user window and the resident
122880-byte system context to `native_disk_init_fionbio_frame`.

The FIONBIO provider owns syscall and command selection. Its private
`u32(-95)` result delegates to the original
`native_disk_init_usercopy_frame`. Every other provider status proceeds
directly to the original NONBLOCK end hook. The end hook receives the low
32-bit provider status and reloads the live capture and context. Its full
64-bit result selects the original normal, terminal or fatal continuation.

Each call reloads its arguments from resident storage. The added sequence
makes no stack reservation and performs no descriptor or file-flag operation.

| Result source | Width | Branch behavior |
| --- | --- | --- |
| NONBLOCK begin | 64 bits | Zero continues; every nonzero result is fatal |
| FIONBIO frame | 32 bits | Exactly `0xffffffa1` delegates; other values reach end |
| Original frame | 32 bits | Every value reaches end |
| NONBLOCK end | 64 bits | Zero returns; exactly 16 exits; other values are fatal |

The FIONBIO frame contract must exclude terminal statuses 16 and 18. The
original provider retains its original terminal behavior. The actual HIA
source, its metadata and provider graph require their own qualification.

## Byte binding

`tests/disk_init_fionbio_transport_binding.py` reconstructs every instruction
and displacement in the 170-byte begin/provider/end interval. It checks all
four direct call targets, the private 32-bit comparison, both argument reload
sequences, and the unchanged full-width begin and end decisions. The function
accepts both final ELF images; a complete runtime caller must also authenticate
all original objects, every metadata section and the complete stack proof.

Removing the single 495-byte source insertion reproduces the original
28412-byte NONBLOCK boot source exactly, Git blob
`da4ca16c9e88cc617be74416741907ea8835815f`. The candidate boot source SHA-256 is
`8dcf04bfadd810e482993b97380e222a13791941003282921e844866737962a5`.

## Actual transport checks

Run the explicit host component:

```sh
python3 tests/test_disk_init_fionbio_transport.py --output build/fionbio-transport
```

The test assembles the actual production fragment and supplies four declared
callee doubles. It exercises 588 paths: 14 begin refusals, 378 delegated
original-provider paths and 196 handled or diagnostic FIONBIO paths. The
private decline and selected provider status are tested with dirty upper
register bits. Begin and end retain full 64-bit comparisons.

The doubles destroy all caller-saved argument registers. Relocation cases
change the captured-frame slot after begin, after FIONBIO and after the
original provider. Checks cover the actual call order and arguments, final
stack pointer, all six callee-saved registers, all four complete raw roots,
the complete system context, every guard and the captured slot. The loaded
fixture text and all 590 source inputs and the tools are reread.

The actual Linux-host execution on 2026-12-17 completed with exit zero and
588 passing transport paths. It executes zero HIA callee bodies and zero
guests. It does not establish native FIONBIO semantics, complete106 runtime
qualification, default adoption or full Linux compatibility.

## Evidence and remaining integration

`validation/fionbio-transport-20261217/` preserves the exact execution
request, original process status and output, and the complete report and
588 traces. The large JSON files use deterministic gzip and Base64 text for
repository retention; `artifact-index.json` records both original and
encoded identities. Decode with:

```python
import base64
import gzip
from pathlib import Path

encoded = Path("traces.json.gz.b64").read_bytes()
raw = gzip.decompress(base64.b64decode(encoded))
Path("traces.json").write_bytes(raw)
```

The next runtime integration must append and bind the real HIA object,
preserve the complete original105 object inventory, bind the new third
User-view metadata member, extend the whole-image stack analysis, and run
same-input Linux/HIA histories. The original105 build and its original
qualification workflow continue independently.
