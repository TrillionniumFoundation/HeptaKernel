# Native HIA bitmap complement — 2026-12-27

The original two-entry HIA bitmap complement implementation now compiles and
executes as native x86-64 code. Its existing source remains byte-identical to
the `fe1b4cb0bfe16d129e6347696d6eb6258b207dff` mainline version:
`da2abbab32e2f77f6929fd6dc46e06098d69ff7bb35d6e95c1d3e9e3e402d977`.
The new native runner supplies the missing machine-execution stage for the
existing source qualification.

## Measured execution

| Category | Calls or processes |
| --- | ---: |
| Original 1,174-case catalog, eight alignment placements each | 9,392 calls |
| All 64 independent source/destination byte-alignment pairs at four word boundaries, both profiles | 512 calls |
| Every possible source-byte value, both profiles | 512 calls |
| Protected-memory calls | 38 calls |
| **Correct-component execution** | **10,454 calls** |
| Separately compiled incorrect providers | 3 providers / 4,659 calls |
| Fresh subject compiler invocations | 8 processes |
| Fresh native prelink compilation and admission | 4 processes / 4 calls |

Both exports retain their three typed arguments and five native register
words. The 32/64 suffix selects Linux unsigned-long bitmap word width; both
entries here execute through the x86-64 native ABI. Both normalize `nbits`
to its low 32 bits, enforce the existing 4,096-byte capture bounds, complement
the entire rounded final word, and preserve the remaining destination bytes.

Ordinary calls compare both complete allocations, including source bytes and
prefix/suffix guards, against the existing independent full-integer XOR
reference. Protected-memory execution adds 20 refusals before any inaccessible
buffer access, six empty calls on inaccessible views, and 12 valid operations
with a read-only source and page-end guards. The maximum 32,768-bit extent is
included. All worker processes retain Python `-I -S -B` isolation.

The three compiled incorrect providers copy without complementing, omit the
low-32-bit normalization, or truncate the complete tail word to one byte.
Their actual native postimages are retained until the first mismatch and
receive separate counts from the correct implementation.

## Build and stack

The pinned native HIA compiler produces each subject object twice; each pair
is byte-identical. Native prelink admission checks the exact exports and ABI,
and the loader compares the complete loaded text with the admitted object.
The retained disassembly derives a 1,736-byte body for each export. The
unchanged threefold allowance plus 4,096-byte reserve requires **9,328 bytes**
per entry under the existing 65,536-byte capacity.

## Complete replay and evidence

The r2 campaign reruns native execution with explicit evidence inventories.
Its reader reconstructs exactly 55 source-input keys and 98 campaign-artifact
keys. Every key binds to its canonical repository or output path, complete
size and hash. Each of the four builds additionally requires the same fixed
18 artifact names. Removing files and their manifest entries together fails
that independent inventory check.

A fresh process reconstructs the full ordered catalog and checks all 10,416
ordinary records, 38 protected records and all three incorrect-provider
traces. All five worker receipts bind the complete command, isolated Python
flags, interpreter identity, zero exit code, full stdout result and empty
stderr. JSON readers reject duplicate keys, including nested and escaped
duplicates. Replay makes zero new subject calls, compiles, or library loads.

The r2 refusal campaign rejects 63 alterations: ten catalog changes, 23
manifest changes, 25 worker-receipt changes and five additional duplicate-key
cases. Receipt controls update the declared file hash along with an in-memory
read overlay, so the semantic validation is exercised while original
execution files remain unchanged.

A separate qualification pins the original r2 report identity and checks all
four complete prelink and linker bindings. It derives the required prelink
receipt from the existing lock, compares gate source, compiler output and
linked text, requires sealed inputs, and checks the linker command, tool,
return code and diagnostics. Twelve controls reject missing gate/link files
and manifest entries, empty prelink receipts, and failed linker receipts
across all four builds. This later qualification preserves the original r2
executing sources and adds no native subject or gate execution.

The [original report, qualification and raw archive](../validation/native-linux-bitmap-complement-v1-20261227/README.md)
retain the exact executed HIA, project inputs, native compiler capsule,
objects, linked text, complete observations and process receipts. Every one
of the archive's 210 members was reread and checked for size, mode and SHA-256.
Its 26,155,904 uncompressed bytes occupy a 3,739,940-byte archive.

## Reproduce

Use fresh absolute output directories from the repository root:

```bash
make -f tools/linux_bitmap_complement_v1.mk restore-linux-bitmap-complement-tools \
  HIA_BITMAP_COMPLEMENT_TOOLS=/absolute/fresh/complement-tools
make -f tools/linux_bitmap_complement_v1.mk test-native-linux-bitmap-complement \
  HIA_BITMAP_COMPLEMENT_TOOLS=/absolute/fresh/complement-tools \
  HIA_BITMAP_COMPLEMENT_OUTPUT=/absolute/fresh/complement-native
make -f tools/linux_bitmap_complement_v1.mk replay-native-linux-bitmap-complement \
  HIA_BITMAP_COMPLEMENT_OUTPUT=/absolute/fresh/complement-native
make -f tools/linux_bitmap_complement_v1.mk test-linux-bitmap-complement-replay \
  HIA_BITMAP_COMPLEMENT_OUTPUT=/absolute/fresh/complement-native
```

Set `HIA_COMPLEMENT_REPORT_SHA256` to the report digest printed by the native
execution command, then qualify that exact report:

```bash
python3 -I -S -B tests/linux_bitmap_complement_native_qualification.py \
  --output /absolute/fresh/complement-native \
  --expected-report-sha256 "$HIA_COMPLEMENT_REPORT_SHA256"
```

The earlier source ABI and authoring fixtures keep their original qualification
records. This new result qualifies ordinary native complement over stable,
independently owned resident buffers. A default kernel caller, cpumask or
allocator adoption, and guest execution remain subsequent integration work.
The full Linux acceptance inventory remains `HOLD`.
