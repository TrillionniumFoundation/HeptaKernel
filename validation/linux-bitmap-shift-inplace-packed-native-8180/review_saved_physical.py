#!/usr/bin/env python3
"""Saved-byte binding only: unchanged original ELF and physical-link functions."""
from pathlib import Path
import ast
import hashlib
import json
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]

def raw_identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def select(path, blob, names):
    raw = path.read_bytes()
    if raw_identity(raw)["git_blob"] != blob:
        raise ValueError("Full original helper differs")
    tree = ast.parse(raw)
    selected = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    if {node.name for node in selected} != names or len(selected) != len(names):
        raise ValueError("Exact complete function selection")
    namespace = {"struct": struct, "hashlib": hashlib}
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(path), "exec"), namespace)
    return namespace, raw_identity(raw)

def main():
    if sys.flags.optimize or not __debug__:
        raise ValueError("Original byte-reader assertions required")
    physical, physical_source = select(ROOT / "delivery/physical-inputs/original-pmm-observer.py",
        "e0a8d753d66c4ca8737cff0a16a65a3722fa5f49", {"need", "identity", "linked_bytes"})
    decoder, decoder_source = select(ROOT / "delivery/physical-inputs/original-elf.py",
        "def4050e08d9a2b64489d4c39e3739a8f0f7853e", {"elf"})
    obj = (ROOT / "compile-01/bitmap-shift-inplace-packed.o").read_bytes()
    native = (ROOT / "native-01/bitmap-shift-inplace-packed-native").read_bytes()
    report_raw = (ROOT / "native-01/report.json").read_bytes()
    expected = {
        "object": "56c4211475a2ea9c4705ebdaff706d3ca285fa14",
        "native": "04debfbaa6190d14887a13078b2b124364db851e",
        "report": "9ffb790cf25cd9665f1b09e99c2e1b055f3a56c9"}
    for name, raw in (("object", obj), ("native", native), ("report", report_raw)):
        if raw_identity(raw)["git_blob"] != expected[name]:
            raise ValueError("Actual saved input differs: " + name)
    original = json.loads(report_raw)
    if original["status"] != "NATIVE_BYTE_SEMANTICS_PASS":
        raise ValueError("Original native result")
    result = physical["linked_bytes"](native, {"shift": obj}, decoder["elf"])
    if result["whole_metadata"] != original["canonical_object"]["metadata"]:
        raise ValueError("Full metadata binding")
    binding = result["bindings"][0]
    if binding["relocations"] != [] or binding["whole_relocated_text"] != original["canonical_object"]["text"]:
        raise ValueError("Full no-relocation text binding")
    output = {
        "schema": "heptakernel.linux-bitmap-shift-inplace-packed-saved-physical-review.v1",
        "status": "PASS", "original_report": raw_identity(report_raw),
        "method": raw_identity(Path(__file__).read_bytes()),
        "original_physical_reader": physical_source, "original_elf_reader": decoder_source,
        "original_helper_result": result,
        "helper_wording_note": "The original helper's fixed 'separate subsequent fixture phase' label is retained verbatim. This byte review occurs after the completed fixture and does not run it.",
        "compiler_invocations": 0, "native_invocations": 0, "guest_invocations": 0}
    destination = ROOT / "delivery/saved-physical-review.json"
    with destination.open("x") as out:
        out.write(json.dumps(output, indent=2) + "\n")
    print(json.dumps(output, sort_keys=True))

if __name__ == "__main__":
    main()
