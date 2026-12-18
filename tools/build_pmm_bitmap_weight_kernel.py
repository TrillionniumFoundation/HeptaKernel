#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile only the named PMM consumer; reuse four measured provider objects.

This opt-in kernel object builder does not invoke a linker, assembler or guest.
Original compiler_call/canonical_object and ELF/metadata readers are loaded
as fixed definitions. The old PMM object's undefined-symbol gate is untouched.
"""
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
import argparse
import ast
import hashlib
import json
import os
import re
import resource
import stat
import struct
import subprocess
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = ROOT / "tools/pmm_bitmap_weight_kernel.json"
CONFIG_ID = {"bytes":7398,"sha256":"19aa0ea3086fee05ed159f12ed5a9edc028637192f69faae4076b3ab120966b8","git_blob":"62339fe7d183c2a1df5074a283c5db191bc28c43"}
NEW_NAME = "pmm_bitmap_integrity_f0"


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def stable(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path, "canonical input path")
    before = path.stat(follow_symlinks=False)
    need(stat.S_ISREG(before.st_mode) and before.st_size <= 64 << 20, "regular bounded input")
    raw = path.read_bytes()
    after = path.stat(follow_symlinks=False)
    need((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
         (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
         "input changed while reading")
    need(len(raw) == before.st_size, "complete input read")
    return raw


def fixed_inputs(config):
    raws, rows = {}, {}
    for label, pin in config["inputs"].items():
        rel = PurePosixPath(pin["path"])
        need(not rel.is_absolute() and ".." not in rel.parts and str(rel) == pin["path"], "fixed relative input")
        path = ROOT / str(rel)
        raw = stable(path)
        need(identity(raw) == {k: pin[k] for k in ("bytes", "sha256", "git_blob")}, "fixed input: " + label)
        raws[label] = raw
        rows[label] = {"path": str(path), **identity(raw)}
    return raws, rows


def selected(raw, names, constants, values, filename):
    tree = ast.parse(raw, filename=filename)
    chosen = []
    found = set()
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            chosen.append(node)
            found.add(node.name)
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id in constants:
                chosen.append(node)
                found.add(node.targets[0].id)
    need(found == set(names) | set(constants), "complete selected original definitions")
    namespace = dict(values)
    exec(compile(ast.Module(body=chosen, type_ignores=[]), filename, "exec"), namespace)
    return SimpleNamespace(**{name: namespace[name] for name in names})


def originals(raws):
    common = {"hashlib": hashlib, "struct": struct, "json": json, "Path": Path}
    frame = selected(raws["frame"], {"need", "identity", "canonical_object", "compiler_call"},
                     {"ELF_HEADER", "SECTION", "SYMBOL"},
                     {**common, "subprocess": subprocess, "time": time}, "original-frame.py")
    elf = selected(raws["elf"], {"elf"}, set(), common, "original-elf.py")
    graph = selected(raws["graph"], {"need", "identity", "metadata", "object_record", "signature"},
                     {"PROFILE"}, {**common, "re": re}, "original-mixed-graph.py")
    boot = selected(raws["bootstrap"], {"sha", "load_lock", "validate_compiler"}, set(),
                    {**common, "LOCK_PATH": ROOT / "compatibility/hia-link-views-toolchain-lock.json"},
                    "original-bootstrap.py")
    return frame, elf, graph, boot


def physical_charge(config, compiler_root, output, fixed_paths, pending=0):
    paths = set(fixed_paths) | {Path(__file__).resolve(), CONFIG_PATH, Path(sys.executable).resolve()}
    for directory in (compiler_root, output):
        for path in directory.rglob("*"):
            need(not path.is_symlink(), "no symbolic member in admitted directory")
            if path.is_dir():
                continue
            paths.add(path)
    inventory = []
    output_total = 0
    for path in sorted(paths):
        need(path.resolve(strict=True) == path, "canonical charged path")
        row = path.stat(follow_symlinks=False)
        need(stat.S_ISREG(row.st_mode) and row.st_size <= config["limits"]["maximum_file_bytes"],
             "charged regular bounded file")
        if path.is_relative_to(output):
            need(row.st_size <= config["limits"]["maximum_output_file_bytes"], "bounded output file")
            output_total += row.st_size
        inventory.append({"path": str(path), "bytes": row.st_size, "mode": row.st_mode & 0o777})
    total = sum(row["bytes"] for row in inventory)
    need(output_total + pending <= config["limits"]["maximum_output_bytes"], "whole builder output budget")
    need(total + pending <= config["limits"]["maximum_physical_bytes"], "admitted physical budget")
    return {"scope": "whole compiler directory, whole builder output, all fixed inputs, this source, config and Python",
            "maximum_total_bytes": config["limits"]["maximum_physical_bytes"],
            "physical_bytes": total, "pending_bytes": pending, "total_with_pending": total + pending,
            "inventory": inventory}


def save(path, raw, mode=0o600):
    need(len(raw) <= 1 << 20, "bounded authored output")
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(mode)


def named_object(raw, old_raw, config, frame, elf, graph):
    canonical = frame.canonical_object(raw, config["metadata"], config["canonical"])
    obj, old = elf.elf(raw), elf.elf(old_raw)
    row = graph.object_record(raw, elf.elf, "consumer", "new named original-58c compile", "consumer.o")
    prior = graph.object_record(old_raw, elf.elf, "prior", "measured six-object consumer", "original-consumer.o")
    need(obj["sections"][".text"]["data"] == old["sections"][".text"]["data"], "whole consumer text unchanged")
    need(set(obj["sections"]) == set(old["sections"]), "same section set")
    renamed = []
    for record in old["records"]:
        renamed.append({**record, "name": NEW_NAME if record["name"] == "f0" else record["name"]})
    need(obj["records"] == renamed, "all original symbol fields except exact public name")
    need(row["metadata"]["imports"] == prior["metadata"]["imports"] and
         row["metadata"]["relocations"] == prior["metadata"]["relocations"], "all imports and CALLs unchanged")
    need(row["metadata"]["exports"] == {NEW_NAME: prior["metadata"]["exports"]["f0"]}, "exact public signature")
    need(row["exports"] == {NEW_NAME: {**prior["exports"]["f0"], "name": NEW_NAME}}, "public wrapper unchanged")
    old_meta = old["sections"][".hia.abi"]["data"]
    meta = bytearray(obj["sections"][".hia.abi"]["data"])
    count = struct.unpack_from("<Q", meta, 16)[0]
    renamed_records = 0
    for index in range(count):
        at = 32 + 320 * index
        kind, length = struct.unpack_from("<QQ", meta, at)
        name = bytes(meta[at + 168:at + 168 + length])
        if kind == 2 and name == NEW_NAME.encode():
            struct.pack_into("<Q", meta, at + 8, 2)
            meta[at + 168:at + 296] = b"f0".ljust(128, b"\0")
            renamed_records += 1
    need(renamed_records == 1 and bytes(meta) == old_meta, "whole metadata exact public-name normalization")
    need(obj["sections"][".rela.text"]["data"] == old["sections"][".rela.text"]["data"],
         "all original relocation bytes")
    return row, canonical


def linked_closure(candidate, raws, config, elf, graph):
    rows = [candidate]
    for name in config["provider_order"]:
        rows.append(graph.object_record(raws[name], elf.elf, name, "retained measured provider",
                                        config["inputs"][name]["path"]))
    exports = {}
    for row in rows:
        for name, signature in row["metadata"]["exports"].items():
            need(name not in exports, "unique closure export")
            exports[name] = {"object": row["label"], "signature": signature}
    imports, calls = 0, []
    for row in rows:
        for name, signature in row["metadata"]["imports"].items():
            need(name in exports and graph.signature(signature) == graph.signature(exports[name]["signature"]),
                 "closed exact typed import")
            imports += 1
        for call in row["metadata"]["relocations"]:
            calls.append({"caller": row["label"], "provider": exports[call["name"]]["object"], **call})
    metadata_bytes = sum(len(elf.elf(raw)["sections"][".hia.abi"]["data"])
                         for raw in [raws["candidate"]] + [raws[k] for k in config["provider_order"]])
    counts = {"objects": len(rows), "exports": len(exports), "imports": imports,
              "external_calls": len(calls), "metadata_bytes": metadata_bytes}
    need(all(counts[k] == config["expected"][k] for k in counts), "five-object exact closure counts")
    need("f0" not in exports and NEW_NAME in exports, "kernel f0 remains exclusively in original kernel object")
    return {"status": "PASS", "counts": counts, "objects": rows, "exports": exports, "calls": calls,
            "native_or_privileged_code_entered": False}


def build(config, compiler_root, output, report):
    raws, pins = fixed_inputs(config)
    report["fixed_inputs"] = pins
    expected_source = raws["old_source"].replace(b"exports(f0)\n", b"exports(pmm_bitmap_integrity_f0)\n", 1)
    expected_source = expected_source.replace(
        b"fn f0(request:readbuf,state:mutbuf,unused:mutbuf)",
        b"fn pmm_bitmap_integrity_f0(request:readbuf,state:mutbuf,unused:mutbuf)", 1)
    need(raws["source"] == expected_source, "only the two qualified-public-name tokens changed")
    need(json.loads(raws["prior_native"])["status"] ==
         "SIX_ORIGINAL_OBJECTS_PMM_AND_PACKED_GUARDED_12136_PASS", "prior real native evidence")
    frame, elf, graph, bootstrap = originals(raws)
    qualification = bootstrap.validate_compiler(compiler_root)
    report["original_compiler_qualification"] = qualification
    binary_raw = stable(compiler_root / "compiler-rebuilt-2")
    need(identity(binary_raw) == config["compiler"], "fixed original 58c executable")
    fixed_paths = [Path(pin["path"]) for pin in pins.values()]
    report["physical_before"] = physical_charge(config, compiler_root, output, fixed_paths, 7 << 20)
    binary = output / "original-compiler"
    save(binary, binary_raw, 0o500)
    one = frame.compiler_call(binary, raws["source"], output, "compile-1", report)
    two = frame.compiler_call(binary, raws["source"], output, "compile-2", report)
    need(one == two, "two complete original compiler outputs agree")
    need(stable(binary) == binary_raw, "executed compiler snapshot unchanged")
    candidate, canonical = named_object(one, raws["old_object"], config, frame, elf, graph)
    closure = linked_closure(candidate, {**raws, "candidate": one}, config, elf, graph)
    report["canonical_object"], report["typed_closure"] = canonical, closure
    need(fixed_inputs(config)[1] == pins and bootstrap.validate_compiler(compiler_root) == qualification,
         "all fixed inputs and original compiler qualification unchanged")
    save(output / "consumer.pending.o", one)
    need(stable(output / "consumer.pending.o") == one, "complete pending object readback")
    report["consumer"] = identity(one)
    report["whole_consumer_text_equal_prior"] = True
    report["physical_after"] = physical_charge(config, compiler_root, output, fixed_paths, 1 << 20)
    report["status"] = "NAMED_CONSUMER_DOUBLE_COMPILE_TYPED_FIVE_OBJECT_CLOSURE_PASS"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler-dir", default=".toolchain/link-views-compiler")
    parser.add_argument("--output", default="build/pmm-bitmap-weight-kernel")
    args = parser.parse_args()
    raw = stable(CONFIG_PATH)
    need(identity(raw) == CONFIG_ID, "exact kernel configuration")
    config = json.loads(raw)
    need(config["schema"] == "heptakernel.pmm-bitmap-weight-kernel-configuration.v1", "configuration schema")
    compiler_root = Path(args.compiler_dir).resolve(strict=True)
    output = Path(args.output).resolve()
    need(output.is_relative_to(ROOT / "build") and output != ROOT / "build", "isolated repository build output")
    need(not output.exists() and not output.is_relative_to(compiler_root) and
         not compiler_root.is_relative_to(output), "fresh output disjoint from original compiler")
    os.umask(0o077)
    output.mkdir(parents=True, mode=0o700)
    report = {"schema": "heptakernel.pmm-bitmap-weight-kernel-build.v1", "status": "FAIL",
              "configuration": identity(raw), "source": identity(stable(Path(__file__).resolve())),
              "python": {"path": str(Path(sys.executable).resolve()), "version": sys.version,
                         **identity(stable(Path(sys.executable).resolve()))},
              "commands": [], "new_hia_compiler_calls": 0, "kernel_link_or_guest_executed": False,
              "whole_kernel_stack_proved": False}
    limits = config["limits"]
    try:
        resource.setrlimit(resource.RLIMIT_AS, (limits["address_space_bytes"], limits["address_space_bytes"]))
        resource.setrlimit(resource.RLIMIT_CPU, (limits["cpu_seconds"], limits["cpu_seconds"]))
        resource.setrlimit(resource.RLIMIT_FSIZE, (limits["maximum_output_file_bytes"], limits["maximum_output_file_bytes"]))
        build(config, compiler_root, output, report)
    except BaseException as exc:
        report["error"] = repr(exc)
        report["traceback"] = traceback.format_exc()
        raise
    finally:
        report["new_hia_compiler_calls"] = sum(bool(row["started"]) for row in report["commands"])
        save(output / "report.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())
    # Publish the Make target only after all checks and the complete report.
    # A failed check or report write leaves original streams and pending bytes,
    # and cannot leave a target that a later Make invocation would accept.
    need(not (output / "consumer.o").exists(), "fresh final object target")
    (output / "consumer.pending.o").rename(output / "consumer.o")


if __name__ == "__main__":
    main()
