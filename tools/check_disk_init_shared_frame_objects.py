#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile two frozen frame sources with the unchanged original producers.

This command emits and observes relocatable objects only. It never links,
loads or enters a subject, library, native prelink, provider or guest.
Original profile observers are used only as verified pure AST functions.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import time


SELECTION_SHA = "b9150506d5d096eccf5ddb9f812d71669b8c17729a1ef7c74bdc71d8492dafc9"
REVIEW_SHA = "e5feabfe5f5d8a5958d315c3ff41d5f17e14ee15e3d0b1eec647d7d2528defbd"
SCALAR_SHA = "a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7"
SOURCE_PINS = {
    "src/disk_init_shared_vm_frame.hepta": "8b8f6c06e2be2dce4ca9a6979f1c99149b9ed10f63df2be7f4732301ad4c6a51",
    "src/disk_init_shared_usercopy_frame.hepta": "55383fc27efc364aa45a1897371025b00301da80edc0923d0284ffc603c6ec0a",
    "compatibility/disk-init-shared-vm-frame-abi.json": "2c371e7bfda44f0607618e6710b23c3b8d400965d5effe7dd8647dc28791acf4",
    "compatibility/disk-init-shared-usercopy-frame-abi.json": "a1182639c7184fc77963b7b8c16fc25698e98e8fcad25bdb828dc64f68686f54",
    "compatibility/disk-init-shared-frames-source-proof.json": "c73c8de2c319192a51ae7b909eca03e24933b766e74f83eebff0472e0b82a8ca",
}
PROFILES = {
    "vm": {
        "source": "src/disk_init_shared_vm_frame.hepta",
        "abi": "compatibility/disk-init-shared-vm-frame-abi.json",
        "producer": "e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b",
        "producer_bytes": 885855,
        "observer": "vm_views_contract.py",
        "observer_sha256": "08ad1afdeaf23813e9292679ec0234d59baf8283dc592fcfd126ed93a3d1c509",
        "section": ".hia.vabi", "magic": "HIAVMW01", "contract": 3,
        "source_profile": "hepta.hia.program.vmviews.v1",
        "records": 16, "external_calls": 19, "exports": 5,
        "members": 555, "source_inputs": 48, "reported_artifacts": 553,
    },
    "user": {
        "source": "src/disk_init_shared_usercopy_frame.hepta",
        "abi": "compatibility/disk-init-shared-usercopy-frame-abi.json",
        "producer": "8451ca285c6eba5f79db672b3ed110d23ccec55d3ebf9807545d555f08397d5a",
        "producer_bytes": 885245,
        "observer": "userviews_contract.py",
        "observer_sha256": "69c9daab5ca89cf33eb5b96bda886e0fcd922083c291de97413c834e3dd4084f",
        "section": ".hia.uabi", "magic": "HIAUVW01", "contract": 4,
        "source_profile": "hepta.hia.program.userviews.v1",
        "records": 21, "external_calls": 35, "exports": 2,
        "members": 527, "source_inputs": 53, "reported_artifacts": 525,
    },
}
ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
SECTION = struct.Struct("<IIQQQQIIQQ")
SYMBOL = struct.Struct("<IBBHQQ")
TYPE_IDS = {"u64": 1, "u32": 3, "readbuf": 6, "mutbuf": 7}
EFFECT_BITS = {"read": 2, "write": 4, "trap": 8, "privilege": 16}


def need(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def fixed(path, digest):
    need(path.is_file() and not path.is_symlink(), "nonregular input: " + str(path))
    raw = path.read_bytes()
    need(identity(raw)["sha256"] == digest, "input differs: " + str(path))
    return raw


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def write_new(path, raw, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(mode)
    need(path.read_bytes() == raw, "written bytes differ: " + str(path))


def verify_toolchain(root, selection, profile):
    """Read all original files, release inputs and qualification bindings."""
    config = PROFILES[profile]
    prefix = "ext2-syscall-" + profile + "-views-compiler/"
    need(selection["archive_prefix"] == prefix, "unexpected toolchain prefix")
    need(selection["compiler_sha256"] == config["producer"], "producer selection")
    records = selection["members"]
    need(len(records) == selection["member_count"] == config["members"], "member count")
    expected = {}
    for row in records:
        name = row["path"]
        need(name.startswith(prefix), "member prefix")
        name = name[len(prefix):]
        need(name and not name.startswith("/") and ".." not in Path(name).parts
             and "\\" not in name and name not in expected, "member path")
        expected[name] = row
    all_paths = list(root.rglob("*"))
    need(not any(p.is_symlink() for p in all_paths), "toolchain symlink")
    actual = {p.relative_to(root).as_posix() for p in all_paths if p.is_file()}
    need(actual == set(expected), "complete original file set differs")
    identities = {}
    for name, row in expected.items():
        raw = fixed(root / name, row["sha256"])
        need(len(raw) == row["bytes"], "member size")
        identities[name] = identity(raw)
    report = json.loads((root / "report.json").read_bytes())
    lock = json.loads((root / "candidate-lock.json").read_bytes())
    qualification = json.loads((root / "qualification/report.json").read_bytes())
    need(report["status"] == "PASS" and report["released"] is True
         and report["compiler_sha256"] == lock["compiler_sha256"] == config["producer"],
         "original release binding")
    need(report["qualification"] == qualification and qualification["status"] == "PASS",
         "full original qualification")
    need(report["qualification_sha256"] == lock["qualification_sha256"]
         == identity(canonical(lock["qualification"]))["sha256"], "stable qualification digest")
    need(report["source_inputs_sha256"] == lock["source_inputs_sha256"]
         == identity(canonical(report["source_inputs"]))["sha256"], "source digest")
    need(len(report["source_inputs"]) == config["source_inputs"], "source input count")
    for name, digest in report["source_inputs"].items():
        need(identities["inputs/" + name]["sha256"] == digest, "release source mismatch")
    need(len(report["artifacts"]) == config["reported_artifacts"], "artifact count")
    for name, entry in report["artifacts"].items():
        need(entry == {key: identities[name][key] for key in ("bytes", "sha256")},
             "original artifact differs: " + name)
    need(len(report["stages"]) == 4, "original stage count")
    for stage in report["stages"]:
        need(stage["exit"] == 0 and stage["sha256"] == config["producer"]
             and stage["bytes"] == config["producer_bytes"], "original stage failure")
    for name in ("compiler", "compiler-seed", "compiler-rebuilt-1", "compiler-rebuilt-2"):
        need(identities[name]["sha256"] == config["producer"]
             and identities[name]["bytes"] == config["producer_bytes"], "four original producers differ")
    return identities


def pure_observer(root, config):
    """Load only unchanged, pinned pure functions, never the native harness."""
    scalar = fixed(root / "inputs/tests/hia_link_scalar_support.py", SCALAR_SHA)
    observer = fixed(root / "inputs/tools" / config["observer"], config["observer_sha256"])
    scalar_ast, observer_ast = ast.parse(scalar), ast.parse(observer)
    functions = [node for node in scalar_ast.body
                 if isinstance(node, ast.FunctionDef) and node.name in ("elf", "sha")]
    need([node.name for node in functions] == ["sha", "elf"], "pure scalar functions")
    observations = [node for node in observer_ast.body
                    if isinstance(node, ast.FunctionDef) and node.name == "inspect_object"]
    need(len(observations) == 1, "pure observer function")
    terminals = [node.value for node in observer_ast.body if isinstance(node, ast.Assign)
                 and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                 and node.targets[0].id == "TERMINALS"]
    need(len(terminals) == 1, "fixed observer terminal map")
    namespace = {"hashlib": hashlib, "struct": struct,
                 "SECTION": config["section"], "MAGIC": config["magic"].encode(),
                 "CONTRACT": config["contract"], "TERMINALS": ast.literal_eval(terminals[0])}
    pure = ast.Module(body=functions + observations, type_ignores=[])
    exec(compile(pure, "<verified-original-pure-object-observers>", "exec"), namespace)
    return namespace["inspect_object"], scalar, observer


def source_signatures(raw, abi, config):
    text = raw.decode("utf-8")
    lines = text.splitlines()
    need(raw.endswith(b"\n") and b"\r" not in raw and all(line for line in lines), "source text")
    need(lines[0] == "hia-asm.v1 " + config["source_profile"] + " selfhost_elf", "source profile")
    metadata = abi["metadata"]
    need(lines[1] == "exports(" + ",".join(metadata["source_export_order"]) + ")", "export order")
    need(abi["source_sha256"] == identity(raw)["sha256"], "ABI source identity")
    need((metadata["contract"], metadata["magic"], metadata["section"], metadata["records"],
          metadata["external_calls"], metadata["expected_metadata_bytes"])
         == (config["contract"], config["magic"], config["section"], config["records"],
             config["external_calls"], 32 + 320 * config["records"]), "authored metadata shape")
    imports, functions = {}, {}
    import_order = []
    for line in lines:
        match = re.fullmatch(r"import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)", line)
        if match:
            name, params, result, effects = match.groups()
            need(name not in imports, "duplicate source import")
            imports[name] = (params.split(",") if params else [], result, effects.split(","))
            import_order.append(name)
        match = re.fullmatch(r"fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\(\w+\)", line)
        if match:
            name, params, result, effects = match.groups()
            need(name not in functions, "duplicate source function")
            functions[name] = ([arg.split(":")[1] for arg in params.split(",")] if params else [],
                               result, effects.split(","))
    need(import_order == metadata["source_import_order"], "import order")
    need(set(imports) == set(metadata["imports"]), "source import set")
    need(len(metadata["exports"]) == config["exports"], "export count")
    calls = re.findall(r'\bcall\([^)]*\) \{"function":"(\w+)"\}', text)
    need(len(calls) == abi["source_counts"]["calls"]
         and len(functions) == abi["source_counts"]["functions"], "source counts")
    expected = {}
    for kind, signatures in (("imports", imports), ("exports", functions)):
        expected[kind] = {}
        for name, row in metadata[kind].items():
            params, result, effects = signatures[name]
            need(len(set(effects)) == len(effects), "duplicate effects")
            declared = ([TYPE_IDS[p] for p in params], TYPE_IDS[result],
                        sum(EFFECT_BITS[e] for e in effects), calls.count(name) if kind == "imports" else 0)
            authored = (row["parameters"], row["result"], row["effects"], row["call_sites"])
            need(declared == authored, "source signature mismatch: " + name)
            need(sum(2 if p in (6, 7) else 1 for p in declared[0]) <= 6, "public ABI word count")
            expected[kind][name] = authored
    need(sum(row[3] for row in expected["imports"].values()) == config["external_calls"], "call count")
    return expected


def canonical_object(raw, metadata, config):
    """Check complete producer layout independently of metadata observation."""
    need(len(raw) >= 64 + 8 * 64, "short ELF object")
    header = ELF_HEADER.unpack_from(raw)
    headers_at = header[6]
    need(headers_at <= len(raw) and len(raw) - headers_at == 8 * 64, "section table extent")
    rows = [SECTION.unpack_from(raw, headers_at + i * 64) for i in range(8)]
    text_bytes = rows[1][5]
    need(0 < text_bytes <= len(raw) - 64, "text size")
    symbols_at = (64 + text_bytes + 7) & ~7
    order = metadata["source_export_order"] + metadata["source_import_order"]
    names = (b"\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0"
             + config["section"].encode() + b"\0")
    strings = b"\0" + b"".join(name.encode("ascii") + b"\0" for name in order)
    symbol_bytes = (2 + len(order)) * 24
    strings_at = symbols_at + symbol_bytes
    names_at = strings_at + len(strings)
    reloc_at = (names_at + len(names) + 7) & ~7
    reloc_bytes = config["external_calls"] * 24
    metadata_at = reloc_at + reloc_bytes
    metadata_bytes = 32 + config["records"] * 320
    expected_end = metadata_at + metadata_bytes
    expected_header = ELF_HEADER.pack(b"\x7fELF\x02\x01\x01" + bytes(9),
        1, 62, 1, 0, 0, expected_end, 0, 64, 0, 0, 64, 8, 4)
    need(raw[:64] == expected_header and len(raw) == expected_end + 512, "canonical header and EOF")
    expected_rows = [
        (0,) * 10,
        (1, 1, 6, 0, 64, text_bytes, 0, 0, 16, 0),
        (7, 2, 0, 0, symbols_at, symbol_bytes, 3, 2, 8, 24),
        (15, 3, 0, 0, strings_at, len(strings), 0, 0, 1, 0),
        (23, 3, 0, 0, names_at, len(names), 0, 0, 1, 0),
        (33, 1, 0, 0, names_at + len(names), 0, 0, 0, 1, 0),
        (49, 4, 0, 0, reloc_at, reloc_bytes, 2, 1, 8, 24),
        (60, 1, 0, 0, metadata_at, metadata_bytes, 0, 0, 8, 0),
    ]
    need(rows == expected_rows, "canonical sections")
    need(raw[64 + text_bytes:symbols_at] == bytes(symbols_at - 64 - text_bytes)
         and raw[names_at + len(names):reloc_at] == bytes(reloc_at - names_at - len(names)), "padding")
    need(raw[strings_at:names_at] == strings and raw[names_at:names_at + len(names)] == names,
         "complete string tables")
    need(raw[symbols_at:symbols_at + 48] == bytes(24) + SYMBOL.pack(0, 3, 0, 1, 0, 0),
         "null and local section symbols")
    expected_metadata = bytearray(config["magic"].encode() + struct.pack("<3Q", 1, len(order), 320))
    offset, spans = 1, []
    for index, name in enumerate(order):
        symbol = SYMBOL.unpack_from(raw, symbols_at + (index + 2) * 24)
        exported = name in metadata["exports"]
        row = metadata["exports" if exported else "imports"][name]
        need(symbol[:4] == (offset, 18, 0, 1 if exported else 0), "canonical symbol identity")
        if exported:
            value, size = symbol[4:]
            need(size > 0 and value <= text_bytes and size <= text_bytes - value, "export span")
            spans.append((value, value + size, name))
        else:
            need(symbol[4:] == (0, 0), "undefined import value")
        params = row["parameters"]
        expected_metadata += struct.pack("<5Q", 2 if exported else 1, len(name), len(params), row["result"], row["effects"])
        expected_metadata += struct.pack("<16Q", *(params + [0] * (16 - len(params))))
        expected_metadata += name.encode().ljust(128, b"\0")
        expected_metadata += struct.pack("<3Q", index + 2, row["call_sites"], config["contract"])
        offset += len(name) + 1
    spans.sort()
    need(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), "export spans overlap")
    need(raw[metadata_at:expected_end] == expected_metadata, "complete canonical metadata")
    return {"complete_canonical_layout_checked": True, "complete_metadata_checked": True,
            "metadata": identity(bytes(expected_metadata)), "text": identity(raw[64:64 + text_bytes]),
            "export_spans": [{"name": n, "offset": a, "bytes": b - a} for a, b, n in spans]}


def compiler_call(binary, source, output, label, report):
    stdout, stderr = output / (label + ".stdout"), output / (label + ".stderr")
    row = {"label": label, "argv": [str(binary)], "cwd": str(output),
           "environment": {"PATH": "", "LC_ALL": "C"}, "stdin": identity(source),
           "started": False, "timeout_seconds": 120}
    report["commands"].append(row)
    started = time.monotonic()
    with stdout.open("xb") as out, stderr.open("xb") as err:
        process = subprocess.Popen([str(binary)], cwd=output, env=row["environment"],
                                   stdin=subprocess.PIPE, stdout=out, stderr=err, close_fds=True)
        row["started"] = True
        try:
            process.communicate(source, timeout=120)
        except BaseException:
            process.kill()
            process.wait()
            row["exit_code"] = process.returncode
            raise
        finally:
            row["seconds"] = round(time.monotonic() - started, 6)
    row["exit_code"] = process.returncode
    row["stdout"], row["stderr"] = identity(stdout.read_bytes()), identity(stderr.read_bytes())
    stdout.chmod(0o600)
    stderr.chmod(0o600)
    need(row["exit_code"] == 0, "compiler refused: " + label)
    need(row["stderr"]["bytes"] == 0, "compiler stderr: " + label)
    return stdout.read_bytes()


def inventory(root):
    result = {}
    for path in sorted(root.rglob("*")):
        need(not path.is_symlink(), "output symlink")
        if path.is_file() and path.name != "report.json":
            result[path.relative_to(root).as_posix()] = {**identity(path.read_bytes()),
                                                        "mode": stat.S_IMODE(path.stat().st_mode)}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source-root", "toolchain-root", "selection", "review", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    need(not sys.flags.optimize and __debug__, "original observers require assertions")
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode,
         "invoke using Python -I -S -B")
    args.source_root = args.source_root.resolve()
    args.toolchain_root = args.toolchain_root.resolve()
    args.output = args.output.absolute()
    need(not args.output.exists(), "output must be new")
    args.output.mkdir(parents=True)
    report = {"schema": "heptakernel.shared-frame-original-objects.v1", "status": "STARTED",
              "commands": [], "profiles": {}, "inputs": {}, "scope": {
                  "static_linker_calls": 0, "native_subject_entries": 0, "native_library_loads": 0,
                  "native_prelink_entries": 0, "providers_executed": 0, "guest_executions": 0,
                  "privileged_subject_execution": 0, "runtime_activation": False,
                  "full_linux_acceptance": "HOLD"}}
    report_path = args.output / "report.json"
    try:
        raw_inputs = {name: fixed(args.source_root / name, digest) for name, digest in SOURCE_PINS.items()}
        selection_raw = fixed(args.selection, SELECTION_SHA)
        review_raw = fixed(args.review, REVIEW_SHA)
        need(json.loads(review_raw)["status"] == "PASS", "source review")
        selection = json.loads(selection_raw)
        need(selection["source_commit"] == "255dbe3992576596bbbf57732f1fc01cb13714db"
             and selection["run_id"] == 49768412257 and selection["artifact_id"] == 17003328898,
             "original source lineage")
        need([p["profile"] for p in selection["profiles"]] == ["vm", "user"], "profile order")
        for name, raw in raw_inputs.items():
            write_new(args.output / "inputs/source" / name, raw)
            report["inputs"][name] = identity(raw)
        for name, raw in (("selection.json", selection_raw), ("independent-source-review.json", review_raw),
                          ("adapter.py", Path(__file__).read_bytes())):
            write_new(args.output / "inputs" / name, raw)
            report["inputs"][name] = identity(raw)
        for selected in selection["profiles"]:
            profile = selected["profile"]
            config = PROFILES[profile]
            compiler_root = args.toolchain_root / selected["archive_prefix"]
            original_files = verify_toolchain(compiler_root, selected, profile)
            observe, scalar, observer = pure_observer(compiler_root, config)
            source = raw_inputs[config["source"]]
            abi = json.loads(raw_inputs[config["abi"]])
            signatures = source_signatures(source, abi, config)
            folder = args.output / profile
            folder.mkdir()
            write_new(folder / "inputs/scalar-observer.py", scalar)
            write_new(folder / "inputs/profile-observer.py", observer)
            binary = folder / "inputs/original-compiler"
            producer = fixed(compiler_root / "compiler-rebuilt-2", config["producer"])
            write_new(binary, producer, mode=0o500)
            state = {"source": identity(source), "abi": identity(raw_inputs[config["abi"]]),
                     "original_compiler": identity(producer), "original_toolchain_root": str(compiler_root),
                     "original_toolchain_files": original_files, "expected_signatures": signatures,
                     "pure_observer_function_names": ["sha", "elf", "inspect_object"],
                     "full_native_harness_imported": False}
            report["profiles"][profile] = state
            first = compiler_call(binary, source, folder, profile + "-compile-1", report)
            second = compiler_call(binary, source, folder, profile + "-compile-2", report)
            need(first == second, "two complete compiler outputs differ")
            write_new(folder / "original.o", first)
            state["object"] = identity(first)
            state["complete_outputs_identical"] = True
            state["canonical_layout"] = canonical_object(first, abi["metadata"], config)
            state["original_profile_observation"] = observe(first, **signatures)
            need(fixed(binary, config["producer"]) == producer, "invoked producer changed")
            need(verify_toolchain(compiler_root, selected, profile) == original_files,
                 "original toolchain changed during compilation")
            state["original_toolchain_reread_unchanged"] = True
        for name, raw in raw_inputs.items():
            need(fixed(args.source_root / name, SOURCE_PINS[name]) == raw, "source changed")
        need(fixed(args.selection, SELECTION_SHA) == selection_raw
             and fixed(args.review, REVIEW_SHA) == review_raw, "evidence changed")
        need(Path(__file__).read_bytes() == (args.output / "inputs/adapter.py").read_bytes(), "adapter changed")
        need(len(report["commands"]) == 4 and all(c["exit_code"] == 0 for c in report["commands"]),
             "actual compiler count")
        report["actual_original_compiler_calls"] = 4
        report["artifacts"] = inventory(args.output)
        need(inventory(args.output) == report["artifacts"], "final artifact readback differs")
        report["status"] = "PASS"
        write_new(report_path, (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())
        print(json.dumps({"status": "PASS", "original_compiler_calls": 4,
              "objects": {p: r["object"] for p, r in report["profiles"].items()},
              "subject_entries": 0, "runtime_activation": False}, sort_keys=True))
    except BaseException as error:
        try:
            report_path.unlink(missing_ok=True)
        except OSError:
            pass
        report["status"] = "FAILED"
        report["error_type"] = type(error).__name__
        report["error"] = str(error)
        try:
            report["artifacts"] = inventory(args.output)
        except BaseException as secondary:
            report["inventory_error_type"] = type(secondary).__name__
        try:
            write_new(report_path, (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())
        except BaseException:
            try:
                report_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


if __name__ == "__main__":
    main()
