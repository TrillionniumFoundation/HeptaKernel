#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replace the resident stat owner's name scan with the complete HIA span provider."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = ROOT / "src/x86_vfs_path_stat_root.hepta"
ORIGINAL_ABI = ROOT / "compatibility/native-vfs-path-stat-root-abi.json"
SOURCE = ROOT / "src/x86_vfs_path_stat_root_string_v1.hepta"
ABI = ROOT / "compatibility/native-vfs-path-stat-root-string-v1-abi.json"
PROVIDER_SOURCE = ROOT / "src/linux_string_span_v1.hepta"
PROVIDER_ABI = ROOT / "compatibility/native-linux-string-span-v1-abi.json"
EXPORT = "native_vfs_path_stat_root_string_v1"
PROVIDER = "native_linux_strnchr_v1"
ORIGINAL_SHA256 = "713f3e3089bbb64365b2909c1d1a3263faed00908312144a2cc43f102357a5b4"
sha = lambda data: hashlib.sha256(data).hexdigest()
IMPORT = "import native_linux_strnchr_v1(readbuf,u64,u64) -> (u64) effects(read,trap)\n"
REPLACEMENT = '''block scan(scan_u:mutbuf,scan_offset:u64,scan_i:u64)
  scan_page:u64 = const() {"value":4096}
  scan_remaining:u64 = int.sub.wrap(scan_page,scan_offset)
  scan_at:usize = int.cast(scan_offset) {"mode":"wrap"}
  scan_length:usize = int.cast(scan_remaining) {"mode":"wrap"}
  scan_view:readbuf = borrow.read_range(scan_u,scan_at,scan_length)
  scan_zero:u64 = const() {"value":0}
  scan_limit:u64 = const() {"value":64}
  scan_result:u64 = call(scan_view,scan_zero,scan_limit) {"function":"native_linux_strnchr_v1"}
  _ = loan.end(scan_view)
  scan_missing:u64 = const() {"value":18446744073709551615}
  scan_not_found:bool = compare.eq(scan_result,scan_missing)
  branch scan_not_found long_name() scanned(scan_result)
block scanned(scanned_result:u64)
  scanned_invalid:u64 = const() {"value":18446744073709551360}
  scanned_fault:bool = compare.eq(scanned_result,scanned_invalid)
  branch scanned_fault fault() terminated(scanned_result)
'''


def require(condition, message):
    if not condition:
        raise ValueError(message)


def function_rows(source):
    return {match.group(1): match.group(0) for match in
            re.finditer(rb"^fn ([A-Za-z0-9_]+)\([^\n]*\n.*?^end\n", source, re.M | re.S)}


def scan_span(source):
    start = source.index("fn pstr_path_capture_name(")
    first = source.index("block scan(", start)
    last = source.index("block terminated(", first)
    require(last < source.index("\nend", start), "Name scan escaped its function")
    return first, last


def compose():
    raw = ORIGINAL.read_bytes()
    prior = json.loads(ORIGINAL_ABI.read_bytes())
    require(sha(raw) == ORIGINAL_SHA256 == prior["source_sha256"], "Original stat owner changed")
    original = raw.decode()
    first, last = scan_span(original)
    text = original[:first] + REPLACEMENT + original[last:]
    text = text.replace("native_vfs_path_stat_root", EXPORT)
    text = text.replace("hepta.hia.program.link-views.v1", "hepta.hia.program.disjoint.v1", 1)
    text = text.replace("exports(" + EXPORT + ")\n", "exports(" + EXPORT + ")\n" + IMPORT, 1)
    source = text.encode()
    old_functions, new_functions = function_rows(raw), function_rows(source)
    require(len(old_functions) == len(new_functions) == 28, "Complete owner function inventory differs")
    for name, body in old_functions.items():
        if name == b"pstr_path_capture_name":
            continue
        destination = EXPORT.encode() if name == b"native_vfs_path_stat_root" else name
        require(new_functions[destination] == body.replace(b"native_vfs_path_stat_root", EXPORT.encode()),
                "An unrelated function changed: " + name.decode())
    contract = dict(schema="heptakernel.native-vfs-path-stat-root-string-v1-abi.v1",
        source=str(SOURCE.relative_to(ROOT)), source_sha256=sha(source), export=EXPORT,
        profile="hepta.hia.program.disjoint.v1", parameters=[6, 7, 6], result=1, effects=14,
        register_words=6, exact_root_bytes=[224, 4096, 9024], syscalls=[4, 6],
        original_source=str(ORIGINAL.relative_to(ROOT)), original_source_sha256=sha(raw),
        provider_source=str(PROVIDER_SOURCE.relative_to(ROOT)), provider_source_sha256=sha(PROVIDER_SOURCE.read_bytes()),
        imports={PROVIDER: dict(parameters=[6, 1, 1], result=1, effects=10, calls=1, register_words=4)},
        closed_graph=dict(objects=2, abi_records=8, external_calls=1, native_gate_capacity=24),
        scan=dict(pointer_base=6291456, page_bytes=4096, maximum_bytes=64, character=0,
                  borrowed_offset="pointer - 6291456", borrowed_bytes="4096 - offset",
                  not_found_maps_to=-36, invalid_maps_to=-14, empty_maps_to=-2,
                  match_maps_to="original capture length"),
        lineage=dict(functions=28, unchanged_private_functions=26,
            changed_private_functions=["pstr_path_capture_name"],
            public_body_change="export rename only", complete_inverse_restores_original=True,
            original_retained=True, machine_code_authored_by_python=False),
        root_aliasing="readonly request and state disjoint from mutable user root",
        provider_complete_object_required=True, fixed_stack_bytes=65536,
        default_runtime_integrated=False, guest_executions=0, full_linux_acceptance="HOLD")
    return source, contract


def undo(source):
    wanted, _ = compose()
    require(source == wanted, "Candidate is not the exact qualified scan replacement")
    text = source.decode()
    require(text.count(REPLACEMENT) == text.count(IMPORT) == 1, "Replacement inventory differs")
    original = ORIGINAL.read_text()
    first, last = scan_span(original)
    text = text.replace(REPLACEMENT, original[first:last], 1).replace(IMPORT, "", 1)
    text = text.replace(EXPORT, "native_vfs_path_stat_root")
    text = text.replace("hepta.hia.program.disjoint.v1", "hepta.hia.program.link-views.v1", 1)
    require(text.encode() == ORIGINAL.read_bytes(), "Inverse did not restore every original byte")
    return text.encode()


def check():
    source, contract = compose()
    require(SOURCE.read_bytes() == source, "Checked-in parallel owner differs")
    require(json.loads(ABI.read_bytes()) == contract, "Checked-in contract differs")
    require(undo(source) == ORIGINAL.read_bytes(), "Complete inverse differs")
    return contract


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    source, contract = compose()
    if args.write:
        SOURCE.write_bytes(source)
        ABI.write_text(json.dumps(contract, indent=2, sort_keys=True) + "\n")
    check()
    print(json.dumps(dict(status="PASS", export=EXPORT, functions=28, complete_inverse=True)))


if __name__ == "__main__":
    main()
