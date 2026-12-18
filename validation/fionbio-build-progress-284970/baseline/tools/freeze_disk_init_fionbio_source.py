#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Freeze exact Git-bound FIONBIO runtime and qualification source inputs."""
from __future__ import annotations
import argparse, hashlib, importlib, json, re, subprocess, sys, time
from pathlib import Path

SCHEMA = "heptakernel.exact-native-source-freeze.v1"
SOURCE_PREFIXES = (".github/", "arch/", "compatibility/", "src/", "tests/", "tools/")
ROOT_FILES = {"Makefile", "LICENSE", "README.md", "Cargo.toml", "Cargo.lock"}

def identity(path):
    path = Path(path)
    assert path.is_file() and not path.is_symlink() and path.resolve() == path
    raw = path.read_bytes()
    return dict(absolute_path=str(path), bytes=len(raw),
        sha256=hashlib.sha256(raw).hexdigest(),
        git_blob_sha1=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
        mode="100755" if path.stat().st_mode & 0o111 else "100644")

def relative_name(name):
    assert isinstance(name, str) and name and "\0" not in name
    path = Path(name)
    assert not path.is_absolute() and ".." not in path.parts
    assert path.as_posix() == name
    return name

def exact_hex(value):
    assert isinstance(value, str) and re.fullmatch("[0-9a-f]{40}", value)
    return value

def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args],
                                   stdin=subprocess.DEVNULL)

def source_graph(root):
    sys.path[:0] = [str(root / "tools"), str(root / "tests")]
    module = importlib.import_module("build_disk_init_fionbio_runtime")
    assert Path(module.__file__).resolve() == root / "tools/build_disk_init_fionbio_runtime.py"
    def names(paths):
        result = []
        for value in paths:
            path = Path(value).resolve()
            assert path.is_relative_to(root) and path.is_file()
            result.append(relative_name(path.relative_to(root).as_posix()))
        assert result and len(result) == len(set(result))
        return sorted(result)
    return names(module.source_paths()), names(module.native.source_paths())

def manifest_rows(path):
    data = json.loads(Path(path).read_bytes())
    assert isinstance(data, list) and data
    rows = {}
    for row in data:
        assert isinstance(row, dict)
        name = relative_name(row["path"])
        assert name not in rows and row["mode"] in ("100644", "100755")
        exact_hex(row["git_blob_sha1"])
        assert type(row["bytes"]) is int and row["bytes"] >= 0
        rows[name] = {key: row[key] for key in ("mode", "bytes", "git_blob_sha1")}
    return rows

def git_rows(root, commit, tree, required):
    assert git(root, "rev-parse", "--show-toplevel").decode().strip() == str(root)
    assert git(root, "rev-parse", "HEAD").decode().strip() == commit
    assert git(root, "rev-parse", commit + "^{tree}").decode().strip() == tree
    rows = {}
    for raw in git(root, "ls-tree", "-r", "-z", "--full-tree", commit).split(b"\0"):
        if not raw:
            continue
        header, raw_name = raw.split(b"\t", 1)
        mode, kind, oid = header.decode("ascii").split()
        name = relative_name(raw_name.decode("utf-8"))
        if not (name.startswith(SOURCE_PREFIXES) or name in ROOT_FILES or name in required):
            continue
        assert kind == "blob" and mode in ("100644", "100755"), name
        assert name not in rows
        rows[name] = dict(mode=mode, git_blob_sha1=exact_hex(oid))
    assert rows and set(required) <= set(rows)
    return rows

def observed_inputs(root, expected):
    observed = {}
    for name, wanted in sorted(expected.items()):
        path = root / relative_name(name)
        assert path.resolve().is_relative_to(root)
        actual = identity(path)
        assert all(actual[key] == value for key, value in wanted.items()), name
        observed[name] = actual
    return observed

def collect(root, commit, tree, manifest=None):
    assert root.is_absolute() and root.resolve() == root and root.is_dir()
    exact_hex(commit)
    exact_hex(tree)
    runtime_names, native_names = source_graph(root)
    required = set(runtime_names) | set(native_names)
    if manifest is None:
        expected = git_rows(root, commit, tree, required)
        source_kind, full_git = "exact-Git-checkout-source-subset", False
        selected_manifest = None
    else:
        manifest = manifest.resolve()
        selected_manifest = identity(manifest)
        expected = manifest_rows(manifest)
        assert required <= set(expected)
        source_kind, full_git = "exact-Git-API-bound-native-subset", False
    files = observed_inputs(root, expected)
    result = dict(
        schema=SCHEMA, source_commit=commit, source_tree=tree,
        source_root=str(root), source_kind=source_kind,
        full_git_checkout=full_git, git_metadata_verified=manifest is None,
        manifest_provenance=("Git HEAD and tree checked directly" if manifest is None
            else "provided Git API leaf manifest; commit and tree attribution verified upstream"),
        staged_file_count=len(files),
        source_count=len(runtime_names), native_source_count=len(native_names),
        all_files=files,
        source_inputs=[dict(path=name, **files[name]) for name in runtime_names],
        native_source_paths=native_names,
        qualification_source_paths=sorted(set(files) - required),
        git_source_manifest=selected_manifest,
        freezer=identity(Path(__file__).resolve()),
        problems=[], native_compilations=0, guest_executions=0,
        observed_unix_ns=time.time_ns())
    if selected_manifest is not None:
        assert identity(manifest) == selected_manifest
    return result

def verify_saved(path):
    path = Path(path).resolve()
    record = json.loads(path.read_bytes())
    assert record["schema"] == SCHEMA and record["problems"] == []
    assert record["native_compilations"] == record["guest_executions"] == 0
    assert record["freezer"] == identity(Path(__file__).resolve())
    root = Path(record["source_root"])
    manifest_row = record["git_source_manifest"]
    manifest = Path(manifest_row["absolute_path"]) if manifest_row is not None else None
    if manifest is not None:
        assert identity(manifest) == manifest_row
    fresh = collect(root, record["source_commit"], record["source_tree"], manifest)
    assert set(fresh) == set(record)
    for key in fresh:
        if key != "observed_unix_ns":
            assert fresh[key] == record[key], key
    return dict(status="PASS", source_commit=record["source_commit"],
        staged_file_count=record["staged_file_count"], source_count=record["source_count"],
        native_source_count=record["native_source_count"], complete_saved_readback=True,
        native_compilations=0, guest_executions=0)

def main():
    if sys.flags.optimize or not __debug__:
        raise SystemExit("Source identity checks require assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path)
    parser.add_argument("--source-commit")
    parser.add_argument("--source-tree")
    parser.add_argument("--git-manifest", type=Path,
                        help="Explicit Git-API-bound staging manifest; marks checkout false")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-only", type=Path)
    args = parser.parse_args()
    if args.verify_only is not None:
        assert all(value is None for value in (args.repository, args.source_commit,
                   args.source_tree, args.git_manifest, args.output))
        result = verify_saved(args.verify_only)
    else:
        assert all(value is not None for value in
                   (args.repository, args.source_commit, args.source_tree, args.output))
        root = args.repository.resolve()
        output = args.output.absolute()
        assert output.parent.is_dir() and not output.exists() and not output.is_symlink()
        record = collect(root, args.source_commit, args.source_tree, args.git_manifest)
        with output.open("x") as stream:
            json.dump(record, stream, indent=2, sort_keys=True)
            stream.write("\n")
        verified = verify_saved(output)
        result = dict(status="EXACT_SOURCE_FREEZE_PASS", report=identity(output),
                      saved_readback=verified, full_linux_acceptance="HOLD")
    print(json.dumps(result, sort_keys=True), flush=True)

if __name__ == "__main__":
    main()
