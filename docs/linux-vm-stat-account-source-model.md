# Source-model evidence for two VM accounting snapshots

One bounded run of the unchanged Python HIA source model completed **2,866 component entries and returns** against the frozen shadow-disabled and shadow-enabled snapshots. All returned statuses and complete allocation bytes agreed with the independent integer oracle. A separate eight-check group observed caller-contract refusals before any HIA source entry.

This is ordinary bytearray source-model evidence. It supplies no original-compiler, native-code, live-MM, volatile/atomic-memory, or runtime-activation qualification.

## Exact source and execution identities

| Item | Git blob |
|---|---|
| Shadow-disabled HIA | `9bdf4fe6f3b9682cf3186bc9d574a6fb99109449` |
| Shadow-enabled HIA | `f22a6887e224d9533dc6829eac1f2ec20e4dfbae` |
| Unchanged source-model core | `17640f77dd5ccaeb1a67042ca2006145cf1b286d` |
| Fixed campaign driver | `e31426a5df092af9f55e70ed14cc5d2022f304a7` |
| Independent source review | `caab6f3c41d18713d9d39478f010403aa7262ec3` |
| Independent pre-run driver review | `cf046202f9cc6f9fc3830f581ac1f7799df7fb50` |
| Original actual report | `669d483d9fe1927d93801900c54e0e53c9808a7d` |

The [original report](../validation/linux-vm-stat-account-model-8180/report.json) is 39,931 bytes, SHA256 `e6f36f96043d1d5560cafe07dd8f13a05d70a9fe6cafa4ac5d2c5b87dc8c6d66`. Its status is `SOURCE_MODEL_CHECKS_PASS`. The run output root is preserved as `/tmp/heptakernel-8180-analysis/vm-stat-account-model-01`.

Before the run, the driver, both independent reviews, and the original model core were reread and checked against their complete byte identities. The driver itself binds all 33 material files in the fixed source delivery manifest, retains the exact input bytes, and loads the unchanged Python model by compiling those verified bytes directly. HIA is passed only to that model's explicit parser. No cached Python module or replacement interpreter is used.

The reviews predate the campaign. Their PASS statuses cover source and driver inspection; they are not attributed as independent executions or independent post-run observations of the 2,866 results.

## Observed returns and path selection

| Profile | Successful status 0 | Shape status 1 | Total entered |
|---|---:|---:|---:|
| Shadow disabled | 1,280 | 153 | 1,433 |
| Shadow enabled | 1,280 | 153 | 1,433 |
| Both | 2,560 | 306 | 2,866 |

The numeric oracle decodes the final observation word as signed 64-bit `npages`, adds it to unsigned counters modulo `2^64`, and derives categories from individual flag bits. This is an independent expression of the frozen HIA's unsigned delta-bit relation. It retains the pinned C priority: executable mapping first, stack second, data third.

| Selected category | Shadow disabled | Shadow enabled |
|---|---:|---:|
| exec | 150 | 150 |
| stack | 368 | 876 |
| data | 532 | 105 |
| no category | 230 | 149 |
| shape refusal | 153 | 153 |

The source functions are conditional on explicit x86-64 LP64 downward-stack profiles. Disabled shadow support ignores bit 37; enabled support uses it only in the stack predicate. An EXEC mapping keeps priority over shadow-stack classification. A WRITE plus shadow-stack mapping selects stack in the enabled profile and data in the disabled profile when the other data conditions permit it.

Each profile's 1,433 cases comprise 576 flag/counter/delta projections, 384 individual flips across all six input words, 256 flag-bit perturbations, 153 input/output shape combinations, 24 zero-delta/full-output checks, 16 disjoint views sharing one backing allocation, and 24 linked snapshot steps. Full flag values, signed extremes, wrapped additions, underflow, shared and growth flags, and prefilled outputs are present in the saved roots. The fixture inventory is retained in [fixture-plan.json](../validation/linux-vm-stat-account-model-8180/fixture-plan.json).

These are enumerated checks. The counts do not assert exhaustive execution of all possible 64-bit observations.

## Complete buffers, guards, and access order

Every normal case retains the entire backing allocation before and after the call, not only its logical output or a digest. The view descriptors identify the backing index, absolute bytearray offset, length, label, and mutability. Guards therefore remain available to a later reviewer.

The completed comparison totals are:

| Compared region | Bytes |
|---|---:|
| Read-only observation payloads | 134,180 |
| Output payloads, including malformed shapes | 88,772 |
| Prefix, gap, and suffix guards | 290,405 |
| Complete allocations | 513,357 |

All 2,560 successful cases observed exactly 48 input byte reads and 32 output byte stores: 122,880 reads and 81,920 stores in total. The driver compares the unchanged model's access-event SHA256 with an independently constructed sequence of all 48 expected reads followed by all 32 expected writes. Each event includes its kind, root label, absolute bytearray offset, and byte value. It also checks the exact output write positions, function entries, category blocks, and zero loan counts.

The event evidence is a checked digest plus aggregate receipt and complete root bytes. It is not a separately saved instruction-by-instruction transcript. A reviewer can reconstruct the expected 80-event sequence from each saved case and compare it with the receipt.

Every shape refusal performs no modelled content load or buffer store and preserves all allocations. This claim is about explicit HIA buffer effects; it does not describe native implementation-stack writes.

The eight overlapping-root checks are recorded separately. They use fully allocated 144-byte Python buffers and the unchanged model's caller-contract check. All refuse with zero model steps, zero source function entries, zero content effects, and unchanged full backing bytes. Their 1,152 compared backing bytes are separate from the 513,357-byte normal-case total. They establish no alias permission: positive source cases retain the original disjoint mutable-view contract.

The run consumed 3,650,281 source-model steps. The largest case used 1,435 steps and local call depth two, within the unchanged-core invocation limits of 10,000 steps and depth four. These are interpreter counters, not native stack measurements.

## Snapshot sequences

Six sequences contain eight calls each, three per profile. Fixtures prepare each next observation's four counter words using the independent oracle. Before a later call, the driver checks those 32 bytes against the previous call's actual saved output. The complete after-image is then retained and the same relation is checked again during saved-stream readback.

Thus the evidence verifies equality between each observed result and the following observed input. Every call uses a fresh allocation; there is no claim of persistent object identity, real MM lifetime, locking, or authenticated counter ownership.

## Raw archive and independent readback

The archive preserves all 41 original run files: 37 captured inputs, the fixture plan, both gzip streams, and the original report. It also includes the preflight, independent driver review, and outer tool observation, for **44 members** and **2,095,439 uncompressed bytes**.

The ZIP is 1,279,952 bytes, SHA256 `723771a8306ab6d6e3a99289d9a851de42acc443e93d5dcdef38e70acb5de8a7`. Nine base64 text parts preserve its exact binary bytes. The archive receipt records the original paths, each member's mode and byte identity, part ordering, and complete byte rereads. Its computed binary Git object identity does not claim that the binary ZIP itself was separately uploaded as a Git object.

The streams inside the archive remain exactly as written by the campaign:

| Stream | Compressed bytes | Decoded bytes | Rows |
|---|---:|---:|---:|
| `run/cases.jsonl.gz` | 1,029,450 | 10,972,094 | 2,866 |
| `run/contract-checks.jsonl.gz` | 1,242 | 12,764 | 8 |

The normal stream's decoded SHA256 is `a5a3a0b8d7c17753db8ee0be2dbdeebfd39116f23851ce7316f979aaf8856bb5`. The contract stream's decoded SHA256 is `b09c86d173820b87d64c8591b4fbf916be97a5228b0d6bf3b5ef2ee0396a6609`. Original reports and gzip bytes were preserved without JSON reserialization or model replay.

To inspect the saved evidence, a reader can concatenate the listed parts after removing their single final LF, base64-decode them, verify the ZIP hash, and read its members as bytes. No saved source needs to be imported or executed:

```python
from pathlib import Path
import base64, hashlib, io, json, zipfile

root = Path("validation/linux-vm-stat-account-model-8180/archive")
receipt = json.loads((root / "archive.json").read_bytes())
parts = []
for item in receipt["base64_parts"]:
    raw = (root / item["path"]).read_bytes()
    assert len(raw) == item["bytes"]
    assert hashlib.sha256(raw).hexdigest() == item["sha256"]
    assert raw.endswith(b"\n")
    parts.append(raw[:-1])
archive = base64.b64decode(b"".join(parts), validate=True)
assert len(archive) == receipt["archive"]["bytes"]
assert hashlib.sha256(archive).hexdigest() == receipt["archive"]["sha256"]
with zipfile.ZipFile(io.BytesIO(archive)) as saved:
    assert saved.namelist() == [m["member"] for m in receipt["members"]]
    for member in receipt["members"]:
        raw = saved.read(member["member"])
        assert len(raw) == member["bytes"]
        assert hashlib.sha256(raw).hexdigest() == member["sha256"]

```

That example is a read-only verification recipe, not an additional executed campaign. A semantic review can then decompress the two recorded streams, independently decode each six-word observation, reconstruct the four counter outputs, compare all allocation and guard bytes, and verify the event summaries and sequence equalities.

The actual archive builder performed only byte reads, ZIP compression/decompression, base64 encoding/decoding, and identity checks. It made zero model, compiler, linker, subject, provider, library, or guest calls. The outer execution tool recorded exit zero and combined progress/summary output; no separate outer stdout/stderr files were captured or invented.
