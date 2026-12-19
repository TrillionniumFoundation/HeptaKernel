#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""First bounded data preflight; parse the generator AST without importing it."""
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

ROOT = Path(__file__).absolute().parent
CONTRACT = {"bytes":8607,"sha256":"22b0eee0a20e60353a5762b677e9b62457315180155d28ef9f68a9138defcef3","git_blob":"c5bdd2268f2bf1fd8617497b50fee1b853e32e01"}
ALLOWED_IMPORTS = {"__future__", "argparse", "hashlib", "json", "os", "pathlib", "re", "stat", "sys"}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def read(path, cap=4 << 20):
    require(path.is_absolute(), "absolute data path")
    for parent in (path, *path.parents):
        require(not parent.is_symlink(), "symlink component")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        a = os.fstat(fd)
        require(stat.S_ISREG(a.st_mode) and a.st_nlink == 1 and 0 <= a.st_size <= cap,
                "bounded unique regular file")
        chunks = []
        left = a.st_size + 1
        while left:
            part = os.read(fd, min(left, 65536))
            if not part:
                break
            chunks.append(part)
            left -= len(part)
        raw = b"".join(chunks)
        b = os.fstat(fd)
        require((a.st_dev, a.st_ino, a.st_size, a.st_mtime_ns, a.st_ctime_ns) ==
                (b.st_dev, b.st_ino, b.st_size, b.st_mtime_ns, b.st_ctime_ns),
                "stable whole read")
        require(len(raw) == a.st_size, "complete bytes")
        return raw
    finally:
        os.close(fd)

def save(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        v = memoryview(raw)
        while v:
            n = os.write(fd, v)
            require(n > 0, "nonzero write")
            v = v[n:]
    finally:
        os.close(fd)
    require(read(path) == raw, "complete saved readback")

def main():
    require(sys.implementation.name == "cpython" and sys.platform == "linux"
            and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
            and not sys.flags.optimize and __debug__, "CPython -I -S -B")
    own = read(Path(__file__).absolute())
    contract_raw = read(ROOT / "whole-inputs.json")
    require(identity(contract_raw) == CONTRACT, "complete fixed contract")
    contract = json.loads(contract_raw)
    require(contract["source_commit"] == "2079ec1e15bcb634c6c3a569e22a577464dacace",
            "fixed source publication")
    originals = {}
    rows = []
    for row in contract["files"]:
        path = ROOT / row["local_path"]
        raw = read(path)
        require(identity(raw) == {k: row[k] for k in ("bytes", "sha256", "git_blob")},
                "whole fixed input: " + row["local_path"])
        os.chmod(path, 0o600)
        require(read(path) == raw, "mode-only input postread")
        originals[row["local_path"]] = raw
        rows.append({**row, "copy_mode": "0600", "whole_identity_matches": True})
    require(len(rows) == 23, "complete data inventory")
    method_path = "method/remap_x86_ready_remaining_callers.py"
    tree = ast.parse(originals[method_path], filename=str(ROOT / method_path), mode="exec",
                     type_comments=True)
    imports = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            require(node.level == 0 and node.module is not None, "no project-relative import")
            imports.append(node.module.split(".")[0])
    require(set(imports) <= ALLOWED_IMPORTS, "only original allowed standard imports")
    assignments = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in ("INPUTS", "BASE_HEAD"):
                    assignments[target.id] = ast.literal_eval(node.value)
    expected_inputs = {r["repository_path"]: {k: r[k] for k in ("bytes", "sha256", "git_blob")}
                       for r in rows if r["local_path"].startswith("inputs/")}
    require(assignments["INPUTS"] == expected_inputs and len(expected_inputs) == 12,
            "parsed literal source input contract")
    require(assignments["BASE_HEAD"] == "512ff37e6197c3732d2e15e50c09e067d67f93f1",
            "original generator base retained")
    authored = json.loads(originals["expected/candidate-manifest.json"])
    expected_rows = {r["repository_path"].split("/candidates/", 1)[1]: r for r in rows
                     if r["local_path"].startswith("expected/src/")}
    require(len(authored["modules"]) == len(expected_rows) == 9, "nine fixed candidates")
    for row in authored["modules"]:
        saved = expected_rows[row["path"]]
        require(all(row[k] == saved[k] for k in ("bytes", "sha256", "git_blob")),
                "authored manifest binds complete expected source")
    require(not (ROOT / "generated-01").exists(), "first fresh generation output")
    for name, raw in originals.items():
        require(read(ROOT / name) == raw, "whole input final preflight read")
    require(read(ROOT / "whole-inputs.json") == contract_raw
            and read(Path(__file__).absolute()) == own, "method and contract postread")
    result = {"schema": "heptakernel.ready-next-nine-generator-data-preflight.v1",
              "status": "PASS_AST_AND_FIXED_DATA_INPUTS",
              "source_commit": contract["source_commit"], "contract": CONTRACT,
              "method": identity(own), "files": rows, "complete_file_count": 23,
              "complete_file_bytes": sum(r["bytes"] for r in rows),
              "generator_AST_parses": 1, "generator_invocations": 0,
              "original_source_files": 12, "candidate_source_files": 9,
              "AST_import_names": sorted(set(imports)), "whole_postreads_equal": True,
              "project_imports": 0, "HIA_compiler_invocations": 0,
              "native_or_guest_executions": 0, "runtime_qualified": False}
    raw = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
    save(ROOT / "preflight-result.json", raw)
    print(json.dumps({"status": result["status"], "result": identity(raw),
                      "generator_invocations": 0}, sort_keys=True))

if __name__ == "__main__":
    main()
