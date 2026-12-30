#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify fixed source bytes and the exact prospective Base64 C input graph only."""
from __future__ import annotations
import argparse
import hashlib
import json
import posixpath
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = Path("compatibility/native-linux-base64-v1-host-reference-lock.json")
EXPECTED_LOCK_SHA256 = "6bafd395f257d232e2b281e8474d2aa5b630b231e2af35c707b827d88bbb6e00"
SOURCE_COMMIT = "b13626feb84eb7ce8992e9c6292f3072575eca88"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
EXPORTS = ("reference_linux_base64_encode_v1", "reference_linux_base64_decode_v1",
           "reference_linux_base64_observations_v1")
C_FLAGS = ("-std=gnu11", "-O2", "-fPIC", "-shared", "-ffreestanding", "-fno-builtin",
           "-fno-stack-protector", "-fno-inline", "-fvisibility=hidden", "-fsigned-char",
           "-fwrapv", "-nostdinc", "-nostdlib", "-Wl,--no-undefined",
           "-Wl,-z,noexecstack", "-Wl,--build-id=none", "-MD")

def require(condition, message):
    if not condition:
        raise ValueError(message)

def unique(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, "Duplicate JSON member: " + name)
        result[name] = value
    return result

def parse(raw):
    def bad_constant(value):
        raise ValueError("Non-JSON constant: " + value)
    return json.loads(raw, object_pairs_hook=unique, parse_constant=bad_constant)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def safe_relative(name):
    require(type(name) is str and name != "", "Empty or non-string path")
    path = Path(name)
    require(not path.is_absolute() and ".." not in path.parts and
            path.as_posix() == name and "\\" not in name,
            "Unsafe or noncanonical repository path: " + name)
    return path

def check(root=ROOT):
    root = Path(root).resolve()
    inputs = {}
    raw_inputs = {}

    def read(name, pin=None):
        relative = safe_relative(name)
        path = root / relative
        for ancestor in (path, *path.parents):
            if ancestor == root:
                break
            require(not ancestor.is_symlink(), "Source symlink: " + name)
        require(path.resolve().is_relative_to(root), "Source leaves its snapshot")
        raw = path.read_bytes()
        got = identity(raw)
        if pin is not None:
            for key in ("bytes", "sha256", "git_blob"):
                require(got[key] == pin[key], "Complete pinned file differs: " + name + "/" + key)
        if name in inputs:
            require(got == {key: inputs[name][key] for key in got},
                    "Repeated input changed: " + name)
        inputs[name] = {"local_path": name, **got}
        raw_inputs[name] = raw
        return raw

    lock_raw = read(LOCK.as_posix())
    require(identity(lock_raw)["sha256"] == EXPECTED_LOCK_SHA256, "Complete host-reference lock differs")
    host = parse(lock_raw)
    require(host["schema"] == "heptakernel.native-linux-base64-host-reference-lock.v1", "Host-lock schema")
    require(host["repository"] == "gregkh/linux" and host["commit"] == LINUX_COMMIT, "Fixed Linux source")
    require(host["source_module"]["repository"] == "TrillionniumFoundation/HeptaKernel" and
            host["source_module"]["commit"] == SOURCE_COMMIT, "Published source commit")
    require(host["source_module"]["snapshot_scope"] == "13 unchanged functional source inputs from the published 17-file source stage",
            "Exact source snapshot scope")
    source_rows = host["source_module"]["required_files"]
    require(len(source_rows) == 13 and len({row["local_path"] for row in source_rows}) == 13,
            "Thirteen distinct frozen source inputs")
    for row in source_rows:
        read(row["local_path"], row)
    source_lock_pin = host["source_lock"]
    source_lock = parse(read(source_lock_pin["local_path"], source_lock_pin))
    require(source_lock["commit"] == LINUX_COMMIT and source_lock["repository"] == "gregkh/linux",
            "Original source lock")
    require(host["required_compiler_flags"] == list(C_FLAGS), "Exact future compiler flags")
    require(host["required_depfile_options"] == ["-MF", "<actual-depfile-path>"], "Real depfile output contract")
    require(host["required_public_exports"] == list(EXPORTS) and host["required_undefined_symbols"] == [],
            "Three public symbols and no undefined symbols")
    require(host["actual_compiler_dependency_gate_passed"] is False and host["actual_ELF_gate_passed"] is False,
            "Source preparation must not claim actual C gates")
    for field in ("C_compiler_calls", "original_C_calls", "native_calls", "subject_library_loads",
                  "source_interpreter_calls", "author_calls"):
        require(host[field] == 0, "No project execution is performed by this preparation")
    require(host["view_contract"]["counter_volatile"] is True and
            host["view_contract"]["original_function_inlining_allowed"] is False and
            host["view_contract"]["WARN_counter_present"] is False,
            "Observable original-entry policy")
    require(host["view_contract"]["counter_low_32"] == "per-wrapper 0 or 1" and
            host["view_contract"]["counter_upper_32"] == "fixed zero", "Getter words")
    require(host["compiler_profile"]["ISO_C_negative_left_shift_guarantee"] is False and
            host["compiler_profile"]["fwrapv_alone_justifies_negative_left_shift"] is False and
            host["compiler_profile"]["implementation"] == "GNU GCC C11 documented signed-left-shift extension",
            "Limited implementation-defined GCC profile")

    parents = {}
    require(len(host["files"]) == 6, "Six complete Linux original files")
    for row in host["files"]:
        require(row["repository"] == "gregkh/linux" and row["commit"] == LINUX_COMMIT,
                "Fixed original source identity")
        require(row["upstream_path"] not in parents, "Duplicate complete original")
        parents[row["upstream_path"]] = read(row["local_path"], row)
    for row in source_lock["files"]:
        original = parents[row["upstream_path"]]
        require(identity(original) == {key: row[key] for key in ("bytes", "sha256", "git_blob")},
                "Copied original differs from frozen HIA source lock")
    require(host["compiled_originals"] == ["lib/base64.c"], "Complete original C translation unit")
    require(host["compiled_original_headers"] == [
                "include/linux/base64.h", "include/asm-generic/int-ll64.h",
                "include/uapi/asm-generic/int-ll64.h"],
            "Three complete original headers are selected")
    require(host["whole_original_translation_unit_modified"] is False, "Original C must not be edited")
    require(host["whole_original_types_h_compiled"] is False and
            host["original_KUnit_executed"] is False, "Original-parent scope")
    require(host["exact_function_regions"] == source_lock["exact_function_regions"] and
            host["complete_forward_reverse_table_macro_region"] ==
            source_lock["complete_forward_reverse_table_macro_region"],
            "Complete original functions and all table macros bound to the source stage")
    for row in [*host["exact_function_regions"], host["complete_forward_reverse_table_macro_region"]]:
        parent = parents[row["upstream_path"]]
        start, length = row["byte_offset"], row["bytes"]
        require(type(start) is int and type(length) is int and 0 <= start and length > 0 and
                start + length <= len(parent), "Original region bounds")
        require(identity(parent[start:start + length]) ==
                {key: row[key] for key in ("bytes", "sha256", "git_blob")},
                "Complete original region is not the locked parent slice")
    require(len(host["compiled_regions"]) == 1, "One exact original bool declaration")
    for row in host["compiled_regions"]:
        raw = read(row["local_path"], row)
        parent = parents[row["upstream_path"]]
        start = row["byte_offset"]
        require(type(start) is int and 0 <= start and start + len(raw) <= len(parent),
                "Bool region bounds")
        require(parent[start:start + len(raw)] == raw and raw == b"typedef _Bool\t\t\tbool;\n",
                "Verbatim complete Linux bool declaration")

    shim_bytes = {}
    require(len(host["host_shims"]) == 6, "Six environment-only shim headers")
    for row in host["host_shims"]:
        require(row["local_path"] not in shim_bytes, "Duplicate environment shim")
        shim_bytes[row["local_path"]] = read(row["local_path"], row)
    require(set(shim_bytes) == {
        "tests/linux_reference/base64_v1_shim/linux/types.h",
        "tests/linux_reference/base64_v1_shim/linux/kernel.h",
        "tests/linux_reference/base64_v1_shim/linux/export.h",
        "tests/linux_reference/base64_v1_shim/linux/string.h",
        "tests/linux_reference/base64_v1_shim/linux/base64.h",
        "tests/linux_reference/base64_v1_shim/asm/bitsperlong.h"}, "Exact environment shim set")
    wrapper_pin = host["host_wrapper"]
    wrapper_name = wrapper_pin["local_path"]
    wrapper = read(wrapper_name, wrapper_pin)
    require(wrapper_pin["exports"] == list(EXPORTS) and wrapper_pin["physical_words"] == [6, 6, 0],
            "Wrapper and getter physical signatures")
    require(wrapper.count(b'static volatile u32 base64_v1_original_entries;\n') == 1 and
            wrapper.count(b'base64_v1_original_entries = 0;\n') == 2 and
            wrapper.count(b'base64_v1_original_entries = 1;\n') == 2 and
            wrapper.count(b'return (u64)base64_v1_original_entries;\n') == 1,
            "Private volatile entry marker, independent reset and direct getter")
    require(wrapper.count(b'#include "base64_v1_locked/lib/base64.c"\n') == 1 and
            wrapper.count(b'#pragma GCC visibility push(hidden)\n') == 1 and
            wrapper.count(b'#pragma GCC visibility pop\n') == 1,
            "Complete original included with hidden visibility")
    require(wrapper.count(b'__attribute__((visibility("default")))\n') == 3, "Exactly three wrapper exports")
    for token in (b"source_length > HIA_MAX_SOURCE", b"destination_length > HIA_MAX_DESTINATION",
                  b"padding > 1 || variant > 2", b"destination_length < required"):
        require(wrapper.count(token) == 2, "Full-word metadata/capacity admission")
    require(wrapper.count(b"required > HIA_MAX_SOURCE") == 1, "Encode int-return domain admission")
    require(wrapper.count(b"return (u64)(s64)base64_encode(source, (int)source_length,") == 1 and
            wrapper.count(b"return (u64)(s64)base64_decode((const char *)source, (int)source_length,") == 1,
            "Actual original result, no reconstructed output/result")
    require(wrapper.count(b"base64_v1_original_entries = 1;\n    return (u64)(s64)base64_") == 2,
            "Volatile original-entry observation immediately at each original call site")
    require(b'#define likely(condition) __builtin_expect(!!(condition), 1)\n' in
            shim_bytes["tests/linux_reference/base64_v1_shim/linux/kernel.h"] and
            b'#define unlikely(condition) __builtin_expect(!!(condition), 0)\n' in
            shim_bytes["tests/linux_reference/base64_v1_shim/linux/kernel.h"],
            "Single-evaluation prediction-only branch environment")
    for row in host["compiler_profile"]["evidence_files"]:
        read(row["local_path"], row)
    html = raw_inputs[host["compiler_profile"]["evidence_files"][0]["local_path"]]
    require(identity(html)["sha256"] == source_lock["reference_semantics"]["retrieved_complete_HTML_sha256"],
            "Same full official GCC page as the frozen source stage")
    require(host["compiler_profile"]["url"] == "https://gcc.gnu.org/onlinedocs/gcc/Integers-implementation.html",
            "Official GCC implementation documentation")
    for row in host["support_files"]:
        read(row["local_path"], row)

    layout = host["compile_input_layout"]
    require(type(layout) is dict and len(layout) == 12, "Twelve distinct future compiler inputs")
    require(len({row["local_path"] for row in layout.values()}) == 12, "Unique compiler input mapping")
    compile_bytes = {}
    for name, row in layout.items():
        safe_relative(name)
        compile_bytes[name] = read(row["local_path"], row)
    require(layout["oracle.c"]["local_path"] == wrapper_name, "Single original-C reference translation unit")
    require(host["compile_include_directories"] == ["include", "base64_v1_locked/include"] and
            host["repository_include_directories"] == [
                "tests/linux_reference/base64_v1_shim",
                "tests/linux_reference/base64_v1_locked/include"], "Only two explicit include roots")
    required = host["required_actual_C_dependency_files"]
    require(type(required) is list and len(required) == len(set(required)) == 12 and
            sorted(required) == sorted(row["local_path"] for row in layout.values()),
            "Exact required actual -MD dependency set")

    def graph(data, start, include_directories, check_disk):
        reached = set()
        pending = [start]
        edges = []
        while pending:
            name = pending.pop()
            if name in reached:
                continue
            require(name in data, "Undeclared include input: " + name)
            reached.add(name)
            for match in re.finditer(rb"^[ \t]*#[ \t]*include[ \t]+([^\r\n]+)", data[name], re.M):
                token = match.group(1).decode("ascii")
                quoted = re.fullmatch(r'"([^"]+)"', token)
                angled = re.fullmatch(r'<([^>]+)>', token)
                require(quoted is not None or angled is not None, "Unsupported computed include")
                operand = (quoted or angled).group(1)
                require(not operand.startswith("/") and "\\" not in operand, "Absolute or non-POSIX include")
                search = ([posixpath.dirname(name)] if quoted else []) + list(include_directories)
                candidates = [posixpath.normpath(posixpath.join(directory, operand)) for directory in search]
                for candidate in candidates:
                    safe_relative(candidate)
                    if check_disk and (root / candidate).exists():
                        require(candidate in data, "Undeclared earlier include search result: " + candidate)
                    if candidate in data:
                        child = candidate
                        break
                else:
                    raise ValueError("Unresolved original include: " + name + " -> " + operand)
                edges.append({"from": name, "include": token, "to": child})
                pending.append(child)
        require(reached == set(data), "Prospective include closure is incomplete")
        return sorted(edges, key=lambda row: (row["from"], row["include"], row["to"]))

    staging_edges = graph(compile_bytes, "oracle.c", host["compile_include_directories"], False)
    repository_bytes = {layout[name]["local_path"]: raw for name, raw in compile_bytes.items()}
    repository_edges = graph(repository_bytes, wrapper_name, host["repository_include_directories"], True)
    require(len(staging_edges) == len(repository_edges) == 13, "Thirteen exact lexical include edges")
    mapped_edges = sorted([{"from": layout[row["from"]]["local_path"], "include": row["include"],
                            "to": layout[row["to"]]["local_path"]} for row in staging_edges],
                          key=lambda row: (row["from"], row["include"], row["to"]))
    require(mapped_edges == repository_edges, "The exact compile staging preserves every include edge")
    read("tools/check_linux_base64_v1_host_reference.py")
    for name, row in inputs.items():
        require(identity((root / name).read_bytes()) == {key: row[key] for key in ("bytes", "sha256", "git_blob")},
                "Input changed during source-only check: " + name)
    return {
        "schema": "heptakernel.base64-host-reference-source-check.v1",
        "status": "PASS_SOURCE_ONLY", "source_commit": SOURCE_COMMIT, "linux_commit": LINUX_COMMIT,
        "complete_original_translation_units": 1, "complete_original_headers": 3,
        "complete_original_files_retained": 6, "compiled_exact_regions": 1,
        "environment_shims": 6, "prospective_C_dependency_count": 12,
        "prospective_C_dependency_files": sorted(required), "prospective_compile_layout": layout,
        "repository_include_edges": repository_edges, "staging_include_edges": staging_edges,
        "required_public_exports": list(EXPORTS), "required_undefined_symbols": [],
        "required_compiler_flags": list(C_FLAGS),
        "actual_C_depfile_observed": False, "actual_C_ELF_observed": False,
        "compiler_profile": host["compiler_profile"], "view_contract": host["view_contract"],
        "source_snapshot_files": 13, "source_bytes_unchanged": True,
        "compiler_calls": 0, "C_compiler_calls": 0, "original_C_calls": 0, "native_calls": 0,
        "source_interpreter_calls": 0, "author_calls": 0, "subject_library_loads": 0, "guest_calls": 0,
        "original_KUnit_executed": False, "default_runtime_adopted": False,
        "full_linux_acceptance": "HOLD", "inputs": inputs}

def reference_files(root=ROOT):
    report = check(root)
    raw = (Path(root).resolve() / LOCK).read_bytes()
    require(identity(raw)["sha256"] == EXPECTED_LOCK_SHA256, "Lock changed after source check")
    return report["inputs"], parse(raw)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    report = check()
    raw = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open("xb") as stream:
        stream.write(raw)
    require(args.report.read_bytes() == raw, "Complete source-check report readback differs")
    print(json.dumps({"status": report["status"], "report": {
        "path": str(args.report.resolve()), **identity(raw)},
        "inputs": len(report["inputs"]), "prospective_C_dependencies": 12,
        "lexical_include_edges": len(report["repository_include_edges"]),
        "compiler_calls": 0, "original_C_calls": 0, "native_calls": 0,
        "source_interpreter_calls": 0, "author_calls": 0}, sort_keys=True))

if __name__ == "__main__":
    main()
