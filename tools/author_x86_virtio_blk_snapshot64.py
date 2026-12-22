#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the fixed 64 MiB snapshot destination with complete driver preservation."""
from __future__ import annotations
import argparse, hashlib, json, re, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/x86_virtio_blk_snapshot64.hepta"
ABI = ROOT / "compatibility/x86-virtio-blk-snapshot64-abi.json"
HEADER = b"hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n"
PINS = {'src/x86_virtio_blk_snapshot.hepta': (7308, '1cc8805079bee08887ac4f8104e931ae27f67affdefdfc192bbcf72b234255cf', 'eed9b38799373490ac433dadfa227b98ea9824aa'), 'src/x86_virtio_blk_legacy_access.hepta': (43013, '92a8c30bad56e90cee31be2e1a59ba7ed27a14cfa0487e2a1a37bce0361bee29', '37452d3ecf10d4b4c4adac3f0c1154e22e03473f'), 'tools/build_hia_virtio_snapshot.py': (4151, 'e7bd259466d0fda03f23b7c3979c516ac85905649807da8f09fa86d7caa424fe', 'abeb3a6899037cb35ef0f495cef2a1e1582e63f2')}
ORIGINAL_COMPOSED_BYTES = 50272
ORIGINAL_COMPOSED_SHA256 = "27ce190007665ab4d696577f304f6efe24f0f7ff0d1292e984fce112acf6425a"
REPLACEMENTS = (
    (b'  s1_expected:u64 = const() {"value":8388608}\n',
     b'  s1_expected:u64 = const() {"value":67108864}\n'),
    (b'  s12_snapshot:u64 = const() {"value":8388608}\n',
     b'  s12_snapshot:u64 = const() {"value":67108864}\n'),
)
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
def require(condition, message):
    if not condition:
        raise ValueError(message)
def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
def inputs():
    rows, contents = [], {}
    for path, (size, digest, blob) in PINS.items():
        raw = (ROOT / path).read_bytes()
        require((len(raw), sha(raw), git_blob(raw)) == (size, digest, blob),
                "Pinned source differs: " + path)
        contents[path] = raw
        rows.append(dict(path=path, bytes=size, sha256=digest, git_blob=blob))
    return rows, contents
def functions(raw):
    text = raw.decode("ascii")
    rows = list(re.finditer(r"(?ms)^fn ([A-Za-z0-9_]+)\([^\n]*\n.*?^end\n", text))
    names = [match.group(1) for match in rows]
    require(names == re.findall(r"(?m)^fn ([A-Za-z0-9_]+)\(", text)
            and len(names) == len(set(names)), "Complete function inventory")
    return {match.group(1): match.group(0).encode("ascii") for match in rows}
def original_source(contents):
    snapshot = contents["src/x86_virtio_blk_snapshot.hepta"]
    driver = contents["src/x86_virtio_blk_legacy_access.hepta"]
    require(snapshot.startswith(HEADER) and driver.startswith(HEADER), "Locked profile")
    require(snapshot.count(b"fn f0(") == driver.count(b"fn f0(") == 1,
            "One entry per original source")
    require(b'"function":"f0"' not in driver, "Nonrecursive driver entry")
    result = snapshot.rstrip() + b"\n" + driver[len(HEADER):].replace(
        b"fn f0(", b"fn snapshot_block_driver(", 1)
    require((len(result), sha(result)) ==
            (ORIGINAL_COMPOSED_BYTES, ORIGINAL_COMPOSED_SHA256),
            "Original complete 27-function composition")
    return result
def derive(original):
    candidate = original
    for old, new in REPLACEMENTS:
        require(candidate.count(old) == 1 and candidate.count(new) == 0,
                "Unique complete constant line")
        candidate = candidate.replace(old, new, 1)
    return candidate
def validate_candidate(candidate, original):
    expected = derive(original)
    require(candidate == expected, "Only the two destination constants may change")
    before, after = functions(original), functions(candidate)
    require(list(before) == list(after) and len(before) == 27 and "f0" in before,
            "Preserve all 27 complete functions")
    restored = candidate
    restored_entry = after["f0"]
    for old, new in REPLACEMENTS:
        require(restored.count(new) == 1 and restored_entry.count(new) == 1,
                "Both replacements belong to the snapshot entry")
        restored = restored.replace(new, old, 1)
        restored_entry = restored_entry.replace(new, old, 1)
    require(restored == original and restored_entry == before["f0"],
            "Complete inverse including program header and all function bytes")
    rows = []
    for name, body in before.items():
        unchanged = body == after[name]
        require(unchanged if name != "f0" else restored_entry == body,
                "Complete function preservation: " + name)
        rows.append(dict(name=name, original_bytes=len(body), original_sha256=sha(body),
                         derived_bytes=len(after[name]), derived_sha256=sha(after[name]),
                         unchanged=unchanged, complete_inverse_equal=True))
    return dict(original_composed_bytes=len(original),
                original_composed_sha256=sha(original),
                whole_function_inventory=27, unchanged_complete_functions=26,
                complete_source_inverse_equal=True,
                changed_lines=[dict(original=old.decode().rstrip(),
                                    derived=new.decode().rstrip())
                               for old, new in REPLACEMENTS],
                functions=rows)
def generated():
    rows, contents = inputs()
    original = original_source(contents)
    candidate = derive(original)
    proof = validate_candidate(candidate, original)
    abi = dict(
        schema="heptakernel.x86-virtio-blk-snapshot64-abi.v1",
        artifact_stage="source_contract",
        source=dict(path=str(SOURCE.relative_to(ROOT)), bytes=len(candidate),
                    sha256=sha(candidate), git_blob=git_blob(candidate)),
        profile="hepta.hia.program.kernel-tlb.v1",
        export="f0",
        caller_link_name="native_ext2_snapshot64",
        signature=dict(arguments=["snapshot_address:u64", "snapshot_bytes:u64",
                                  "first_sector:u64", "sector_count:u64", "poll_budget:u64"],
                       result="u64", registers=["RDI", "RSI", "RDX", "RCX", "R8"],
                       result_register="RAX"),
        effects=["privilege", "atomic", "read", "write", "trap"],
        destination=dict(base=67108864, maximum_bytes=8388608, exclusive_end=75497472,
                         required_alignment=4096, supervisor_writable_identity_mapping=True),
        preserved_device_ranges=dict(dma_base=4194304, dma_bytes=36864,
                                     context_base=5242880, context_bytes=256,
                                     payload_base=4227584),
        bounds=dict(sector_bytes=512, sector_count_min=1, sector_count_max=16384,
                    poll_budget_min=1, poll_budget_max=1000000,
                    snapshot_bytes_relation="sector_count * 512",
                    extent_relation="first_sector + sector_count <= UINT64_MAX"),
        results=dict(success="0", invalid="18446744073709551594",
                     timeout="18446744073709551506",
                     device_failure="Original driver result, unchanged"),
        caller_obligations=[
            "Before entry, bind the complete requested destination to admitted RAM and exclusive reservations.",
            "Maintain writable supervisor identity mapping and nonoverlap with all code, stack and protected records.",
            "Reserve the original DMA and zero-initialized context with the original exclusive-device and CPU-mode contract.",
            "A failed or timed-out request cannot authorize reuse of device, DMA, context or partial snapshot bytes.",
            "Capture needed completed-device metadata before any later valid change of its software storage.",
            "This source does not reset or quiesce a device; later DMA reuse requires its own device-lifetime proof.",
            "Invoke before later phases that reuse these fixed software addresses, with no overlapping ownership.",
            "A new native graph must prove complete caller stack, memory admission and actual device execution."
        ],
        provenance=dict(pinned_inputs=rows, **proof),
        qualification=dict(source_byte_relation_only=True,
                           execution_evidence="Separate immutable build and guest receipts",
                           default_runtime_adopted=False, full_linux_acceptance="HOLD"))
    return candidate, (json.dumps(abi, sort_keys=True, indent=2) + "\n").encode(), abi
def check():
    candidate, abi_bytes, abi = generated()
    require(SOURCE.read_bytes() == candidate, "Generated HIA differs")
    require(ABI.read_bytes() == abi_bytes, "Generated ABI differs")
    return abi
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        result = check()
    else:
        candidate, abi_bytes, result = generated()
        SOURCE.parent.mkdir(parents=True, exist_ok=True)
        ABI.parent.mkdir(parents=True, exist_ok=True)
        SOURCE.write_bytes(candidate)
        ABI.write_bytes(abi_bytes)
    print(json.dumps(dict(schema=result["schema"], status="PASS",
                          source=result["source"], functions=27,
                          unchanged_complete_functions=26,
                          complete_source_inverse_equal=True,
                          actual_hia_compiler_processes=0, native_calls=0,
                          privileged_calls=0, guest_executions=0), sort_keys=True))
if __name__ == "__main__":
    main()
