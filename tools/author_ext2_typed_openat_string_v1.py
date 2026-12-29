#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive captured ext2 openat using the complete bounded string provider."""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Openat string source checks require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import author_ext2_typed_openat_v2 as previous

base = previous.previous
EXPORT = "native_ext2_typed_openat_string_v1"
IMPORT = "native_linux_strnchr_v1"
SOURCE_REL = "src/ext2_typed_openat_string_v1.hepta"
ABI_REL = "compatibility/native-ext2-typed-openat-string-v1-abi.json"
PROVIDER_REL = "src/linux_string_span_v1.hepta"
V2_BLOB = "ff50198f4ad3a1f6dc05b438770b672b5a7b6bec"
PROVIDER_BLOB = "c0a18ef3c9fca067d7a01bdfbb6ce15eb36b4931"
IMPORT_LINE = "import native_linux_strnchr_v1(readbuf,u64,u64) -> (u64) effects(read,trap)\n"
CAPTURE = "fn top_capture_v1(start_path:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(start_path:readbuf)\n  capture_zero:u64 = const() {\"value\":0}\n  capture_limit:u64 = const() {\"value\":4096}\n  capture_length:u64 = call(start_path,capture_zero,capture_limit) {\"function\":\"native_linux_strnchr_v1\"}\n  capture_found:bool = compare.lt(capture_length,capture_limit)\n  branch capture_found done(capture_length) too_long()\nblock done(done_index:u64)\n  ret(done_index)\nblock too_long()\n  too_long_value:u64 = const() {\"value\":18446744073709551580}\n  ret(too_long_value)\nend\n"

def blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

def original_source(inputs):
    raw = previous.derive_source(inputs)
    base.require(blob(raw) == V2_BLOB, "Frozen complete v2 source changed")
    base.require((ROOT / previous.SOURCE_REL).read_bytes() == raw, "Checked-in v2 source differs")
    provider = (ROOT / PROVIDER_REL).read_bytes()
    base.require(blob(provider) == PROVIDER_BLOB, "Complete frozen string provider changed")
    return raw

def derive_source(inputs):
    raw = original_source(inputs)
    text = raw.decode()
    old_capture = base.functions(text)["top_capture_v1"]
    text = base.replace_once(text, "exports(" + previous.EXPORT + ")", "exports(" + EXPORT + ")")
    text = base.replace_once(text, "fn " + previous.EXPORT + "(", "fn " + EXPORT + "(")
    anchor = "import " + base.IMPORT + "(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n"
    text = base.replace_once(text, anchor, anchor + IMPORT_LINE)
    text = base.replace_once(text, old_capture, CAPTURE)
    result = text.encode()
    inverse_report(result, inputs)
    base.module_capacity(text, inputs)
    return result

def inverse_report(source, inputs):
    text = source.decode() if isinstance(source, bytes) else source
    original = original_source(inputs)
    old = base.functions(original.decode())
    current = base.functions(text)
    base.require(current["top_capture_v1"] == CAPTURE, "Capture provider call changed")
    restored = base.replace_once(text, CAPTURE, old["top_capture_v1"])
    restored = base.replace_once(restored, IMPORT_LINE, "")
    restored = base.replace_once(restored, "exports(" + EXPORT + ")", "exports(" + previous.EXPORT + ")")
    restored = base.replace_once(restored, "fn " + EXPORT + "(", "fn " + previous.EXPORT + "(")
    base.require(restored.encode() == original, "Complete v2 inverse differs")
    retained = {name: base.identity(body.encode()) for name, body in old.items()
                if name not in (previous.EXPORT, "top_capture_v1")}
    base.require(len(current) == len(old) == 53 and len(retained) == 51, "Function inventory differs")
    base.require(all(current[name] == old[name] for name in retained), "Retained function changed")
    base.require(base.calls(text) - set(current) == {base.IMPORT, IMPORT}, "External graph differs")
    return dict(complete_v2_inverse=True, frozen_v2=base.identity(original),
        retained_complete_functions=retained, source_functions=53,
        changed_helper="top_capture_v1", renamed_public_export=True,
        string_provider=base.identity((ROOT / PROVIDER_REL).read_bytes()),
        complete_string_provider_retained=True, provider_value=0, provider_count=4096,
        path_shape_checked_before_provider=True, no_terminator_errno=-36,
        empty_path_errno=-2, parent_traversal_and_publication_unchanged=True,
        error_precedence_unchanged=True)

def abi_document(inputs):
    document = copy.deepcopy(previous.abi_document(inputs))
    document.pop("preparation_projection", None)
    source = derive_source(inputs)
    document.update(schema="heptakernel.native-ext2-typed-openat-string-v1-abi.v1",
        export=EXPORT, exports=[EXPORT], source=dict(path=SOURCE_REL, **base.identity(source)),
        derivation=inverse_report(source, inputs),
        ordinary_payload_capacity=base.module_capacity(source.decode(), inputs))
    document["string_provider_integration"] = dict(source=PROVIDER_REL, imported_export=IMPORT,
        signature=dict(parameters=["readbuf", "u64", "u64"], result="u64", effects=["read", "trap"]),
        object_graph=["ext2_dir_linear", "linux_string_span_v1", "ext2_typed_openat_string_v1"],
        graph_objects=3, graph_exports=8, graph_abi_records=10, graph_external_calls=2,
        terminator_scan="First NUL strictly within the admitted 4096-byte path view",
        missing_terminator="Map the provider's not-found result to existing -ENAMETOOLONG",
        rest_of_public_entry="Exact v2 function bodies and original error priority")
    return document

def abi_bytes(inputs):
    return (json.dumps(abi_document(inputs), indent=2, sort_keys=True) + "\n").encode()

def source_paths():
    return sorted(set(previous.source_paths()) | {Path(__file__).resolve(), ROOT / SOURCE_REL,
        ROOT / ABI_REL, ROOT / PROVIDER_REL, ROOT / "compatibility/native-linux-string-span-v1-abi.json",
        ROOT / "tests/ext2_typed_openat_string_v1_build.py",
        ROOT / "tests/run_ext2_typed_openat_string_v1_native.py",
        ROOT / "tests/test_ext2_typed_openat_string_v1_replay.py"}, key=str)

def check():
    previous.check()
    inputs = base.read_inputs()
    source = derive_source(inputs)
    base.require((ROOT / SOURCE_REL).read_bytes() == source, "Candidate source differs")
    base.require((ROOT / ABI_REL).read_bytes() == abi_bytes(inputs), "Candidate ABI differs")
    return dict(status="SOURCE_PASS", source=base.identity(source),
        **inverse_report(source, inputs), capacity=base.module_capacity(source.decode(), inputs),
        native_calls=0, guest_calls=0)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    base.require(not (args.write and args.check), "Choose write or check")
    if args.write:
        inputs = base.read_inputs()
        (ROOT / SOURCE_REL).write_bytes(derive_source(inputs))
        (ROOT / ABI_REL).write_bytes(abi_bytes(inputs))
    result = check()
    print(json.dumps({key: value for key, value in result.items() if key != "retained_complete_functions"},
                     sort_keys=True))

if __name__ == "__main__":
    main()
