from pathlib import Path
import ast
import hashlib
import json
import os
import stat
import struct

ROOT = Path("/tmp/heptakernel-int-sqrt-8180-recovered-01")
EXPECTED = ROOT / "preflight-inputs.json"


def need(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def read(path):
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and not path.is_symlink()
         and 0 <= before.st_size <= 16 * 1024 ** 2, "Bounded regular input")
    raw = path.read_bytes()
    after = path.lstat()
    fields = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mode, s.st_mtime_ns, s.st_ctime_ns)
    need(fields(before) == fields(after), "Input changed while reading")
    return raw, {"path": str(path), "mode": stat.S_IMODE(before.st_mode), **identity(raw)}


def same(raw, expected, label):
    got = identity(raw)
    need(all(got[key] == expected[key] for key in ("bytes", "sha256", "git_blob")), label)


def restore(changed, contexts, reverse=False):
    pairs = list(reversed(contexts)) if reverse else contexts
    for pair in pairs:
        before, after = (pair["after"], pair["before"]) if reverse else (pair["before"], pair["after"])
        need(changed.count(before) == 1, "Nonunique whole context")
        changed = changed.replace(before, after, 1)
    return changed


def main():
    expected_raw, expected_record = read(EXPECTED)
    expected = json.loads(expected_raw)
    need(expected["schema"] == "heptakernel.int-sqrt-preflight-inputs.v1", "Input schema")
    local_records = []
    for row in expected["files"]:
        path = ROOT / row["path"]
        raw, record = read(path)
        same(raw, row, "Complete local input " + row["path"])
        local_records.append(record)
    compile_source = (ROOT / "compile_once.py").read_text()
    reader_source = (ROOT / "check_saved_compile.py").read_text()
    relation = json.loads((ROOT / "compile-source-relation.json").read_bytes())
    compile_parent = (ROOT / "original/lcm_compile_once.py").read_text()
    reader_parent = (ROOT / "original/lcm_check_saved_compile.py").read_text()
    for changed, parent, relation_key in ((compile_source, compile_parent, "compile_method"),
                                           (reader_source, reader_parent, "saved_byte_reader")):
        part = relation[relation_key]
        same(parent.encode(), part["original"], "Complete original method")
        same(changed.encode(), part["changed"], "Complete changed method")
        need(restore(parent, part["contexts"]) == changed
             and restore(changed, part["contexts"], True) == parent, "Whole-file two-way relation")
        ast.parse(changed)
    compile_tree = ast.parse(compile_source)
    need(sum(isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
             and isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess"
             and node.func.attr == "Popen" for node in ast.walk(compile_tree)) == 1, "Single compiler launch site")
    frame, frame_record = read(ROOT / "original/canonical-frame.py")
    same(frame, relation["canonical_frame"], "Complete original canonical frame")
    definitions = [node for node in ast.parse(frame).body if isinstance(node, ast.FunctionDef)
                   and node.name in {"need", "identity", "canonical_object"}]
    need(len(definitions) == 3, "Three complete original parser definitions")
    canonical = json.loads((ROOT / "canonical-plan.json").read_bytes())
    need(canonical["metadata"] == {"source_export_order": ["int_sqrt"], "source_import_order": [],
         "imports": {}, "exports": {"int_sqrt": {"parameters": [1], "result": 1,
                                              "effects": 8, "call_sites": 0}}},
         "Single scalar export")
    need(canonical["profile"] == {"section": ".hia.abi", "magic": "HIALVW01",
         "records": 1, "external_calls": 0, "contract": 1}, "Canonical profile")
    metadata = b"HIALVW01" + struct.pack("<3Q", 1, 1, 320)
    metadata += struct.pack("<5Q", 2, 8, 1, 1, 8) + struct.pack("<16Q", 1, *([0] * 15))
    metadata += b"int_sqrt".ljust(128, b"\0") + struct.pack("<3Q", 2, 0, 1)
    same(metadata, canonical["expected_complete_metadata"], "All 352 predicted bytes")
    predicted_hex, _ = read(ROOT / "source/validation/linux-int-sqrt-source-8180/expected-metadata.hex")
    need(predicted_hex == metadata.hex().encode() + b"\n", "Complete original expected hex")
    same(predicted_hex, canonical["expected_hex"], "Expected hex identity")
    hia, _ = read(ROOT / "source/src/linux_int_sqrt.hepta.in")
    same(hia, canonical["source"], "Full frozen HIA")
    need(hia.splitlines()[:2] == [b"hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf",
                                b"exports(int_sqrt)"], "Exact source profile and export")
    qualification = json.loads((ROOT / "qualification-inputs.json").read_bytes())
    need(len(qualification["files"]) == 49, "Complete original qualification inventory")
    qualification_records = []
    for row in qualification["files"]:
        raw, got = read(Path(row["path"]))
        same(raw, row, "Original qualification file")
        need(got["mode"] == row["mode"], "Original qualification mode")
        qualification_records.append(got)
    need(sum(row["bytes"] for row in qualification_records) == 9995714, "Complete qualification bytes")
    compiler_path = "/workspace/scratch/8180d1087e74/views3-local-original-02/complete-inputs/restored/ordinary/compiler"
    compiler_record = next(row for row in qualification_records if row["path"] == compiler_path)
    need(compiler_record["git_blob"] == "56a78bd57f33313b8ecbec3a87cf10794940956f"
         and compiler_record["bytes"] == 810457, "Exact original compiler")
    hosts = []
    for row in expected["host_executables"]:
        path = Path(row["requested_path"]).resolve(strict=True)
        need(str(path) == row["path"], "Host resolution changed")
        raw, got = read(path)
        same(raw, row, "Host executable")
        need(got["mode"] == row["mode"], "Host executable mode")
        hosts.append({"role": row["role"], "requested_path": row["requested_path"], **got})
    inventory = []
    for path in sorted(ROOT.rglob("*")):
        if path.is_dir():
            continue
        _, record = read(path)
        inventory.append(record)
    union = {row["path"]: row for row in inventory + qualification_records + hosts}
    physical = sum(row["bytes"] for row in union.values())
    reserve = 32 * 1024 ** 2
    need(len(union) < 256 and physical + reserve < 128 * 1024 ** 2, "Complete input/retention admission")
    filesystem = os.statvfs(ROOT)
    free = filesystem.f_bavail * filesystem.f_frsize
    need(free > reserve, "Available temporary space")
    for name in ("compile-01", "object-review"):
        path = ROOT / name
        need(not path.exists() and not path.is_symlink(), "Future output must be absent")
    need(read(EXPECTED)[0] == expected_raw, "Expected input catalog changed")
    result = {
        "schema": "heptakernel.int-sqrt-double-compile-preflight.v1", "status": "SOURCE_INPUT_AND_BUDGET_PASS",
        "preflight_input_catalog": expected_record,
        "complete_local_inputs": local_records,
        "complete_current_task_inventory_before_this_receipt": inventory,
        "complete_original_qualification": qualification_records,
        "host_executables": hosts, "compiler": compiler_record, "canonical_frame": frame_record,
        "compile_contexts": 4, "saved_reader_contexts": 9,
        "whole_original_and_changed_methods_equal_under_both_context_directions": True,
        "all352_independently_reconstructed_metadata_bytes_equal": True,
        "expected_complete_metadata": identity(metadata),
        "qualification_files": 49, "qualification_bytes": 9995714,
        "budget": {"counted_files": len(union), "counted_bytes": physical,
                   "reserved_growth_bytes": reserve, "total_with_reserve": physical + reserve,
                   "admission_ceiling_bytes": 128 * 1024 ** 2, "tmp_free_bytes": free,
                   "scope": "Complete enumerated inventory plus planned growth, not a realtime quota or hermetic host SDK."},
        "compile_output_absent": True, "object_review_output_absent": True,
        "actual_HIA_compiler_calls": 0, "actual_GCC_calls": 0, "actual_native_entries": 0,
        "actual_guest_entries": 0, "candidate_compiler_or_object_executed": False,
        "original_canonical_functions_executed": False,
        "scope": "Own Python read/hash/AST/metadata-only preparation. All original source and qualification inputs remain unchanged. Peer and ROOT execution admission are separate gates."
    }
    raw = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()
    destination = ROOT / "preflight.json"
    with destination.open("xb") as stream:
        stream.write(raw)
    destination.chmod(0o600)
    need(read(destination)[0] == raw, "Preflight receipt saved bytes")
    print(json.dumps({"status": result["status"], "report": identity(raw),
                      "report_text": raw.decode(), "new_subject_calls": 0}, sort_keys=True))


if __name__ == "__main__":
    main()
