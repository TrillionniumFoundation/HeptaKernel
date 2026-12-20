#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded source-only preparation and fresh-byte timing; no project native entry."""
from __future__ import annotations

# ctypes is initialized as part of this explicit stdlib bootstrap. Its PyDLL(None)
# initialization precedes the denial hook; no repository module is imported here.
import argparse
import ast
import contextlib
import ctypes
import hashlib
import importlib.util
import json
import os
import re
import resource
import signal
import stat
import sys
import time
import traceback
import types
from pathlib import Path

REPOSITORY = "TrillionniumFoundation/HeptaKernel"
OWNER_REF = "refs/heads/codex/hia-task-wait-family-runtime100-20261219"
CONTROLLER = "ci/check_waitid_wait4_source_only.py"
WORKFLOW = ".github/workflows/hia-waitid-wait4-source-only.yml"
COMPOSITION_BASE = "fe2fecd7295cb2f1583f2a9ea9f6cf9d5828dfab"
WAIT4_FOUR_SOURCE_BASE = "04db41aede3905e95a590604064942d36fc92082"
WAIT4_SUPPORT_BASE = "688d51e32aca375d6093041ca7911da77f8e39ad"
WAIT4_SUPPORT_TREE = "ad6f4bd3ad5ed94260ab6422fd00ce89bc612ca5"
REFERENCE_WORKFLOW_BLOB = "da8e4ea0707acc182bf0846ea66fedb4852f9727"
MIB = 1024 * 1024
MAX_ACCEPTED_ARTIFACT_BYTES = 128 * MIB
POLICY_PHASE = "stdlib-bootstrap"
PROJECT_ROOT = None
DENIALS = []
EXPECTED_PROBES = []
PINS = {
    "src/task_waitid_normal_siginfo_step.hepta": "dc4b0d63c1e8316f8ca7abc92687acc5ba2981f9",
    "compatibility/task-waitid-normal-siginfo-step-abi.json": "9e1207f11c4ad6406fd80d019844a1763c4fd3bd",
    "tools/author_task_waitid_normal_siginfo_step.py": "7aeb6a3f39aafc58419836187cad038139a10336",
    "docs/native-task-waitid-normal-siginfo-step.md": "388d62a453ad47d128071bc56f0cc197c2cac635",
    "tests/task_waitid_normal_siginfo_step_build_support.py": "e4ddbac4d21ff3f1b39fd943004ac41ed08736c9",
    "tests/test_task_waitid_normal_siginfo_step.py": "24a9280ba760ed67047bfdde21bb43f9bdb0f616",
    "src/task_wait4_normal_step.hepta": "521569e50bbd60bc24945f3fe42b351124f1c04f",
    "compatibility/task-wait4-normal-step-abi.json": "ed7e76e2a61f8e724544d2ab2739f863a2fe76db",
    "tools/author_task_wait4_normal_step.py": "a7e67da6694c70564386dbb8d22173f6cbfd2f7a",
    "docs/native-task-wait4-normal-step.md": "484eeedb05263e39e58aaa9c48d81814bcdb80f7",
    # Historical WAIT4_SUPPORT_BASE/TREE describe the original dd7 support baseline.
    # This independently selected source-discovery130 builder is 30008 bytes,
    # SHA256 88ed480263515c72a4d95107ebdfc8280e3b80679d4276b0b6a56fc3e9fb70da.
    # No published candidate commit is claimed; current checkout/snapshot receipts bind it.
    "tests/task_wait4_normal_step_build_support.py": "7c4e4e9e19366f1786f60b4e34ed766f53564476",
    "tests/test_task_wait4_normal_step.py": "c1f43a0f33f8740e16d540b031f28118cd943f9c",
}
COMPONENTS = (
    ("composition", "tests/test_task_waitid_normal_siginfo_step.py",
     "tests/task_waitid_normal_siginfo_step_build_support.py", 994),
    ("wait4", "tests/test_task_wait4_normal_step.py",
     "tests/task_wait4_normal_step_build_support.py", 1680),
)
META_COMMANDS = (
    ("git-version", ["git", "--no-pager", "--version"]),
    ("object-format", ["git", "--no-pager", "rev-parse", "--show-object-format"]),
    ("head", ["git", "--no-pager", "rev-parse", "--verify", "HEAD"]),
    ("commit", ["git", "--no-pager", "cat-file", "commit", "HEAD"]),
    ("tree", ["git", "--no-pager", "cat-file", "tree", "HEAD^{tree}"]),
    ("tree-list", ["git", "--no-pager", "ls-tree", "-r", "-z", "--full-tree", "HEAD"]),
)

class ProjectExecutionDenied(RuntimeError):
    pass

def audit_hook(event, args):
    # Deliberately no open/compile counters. Denial-only event inspection is kept
    # during all measurements and installed before any repository module import.
    forbidden = (
        event.startswith("subprocess.")
        or event in {
            "os.system", "os.exec", "os.posix_spawn", "os.fork", "os.forkpty",
            "os.startfile", "os.startfile/2", "pty.spawn",
            "ctypes.dlopen", "ctypes.dlsym", "ctypes.dlsym/handle",
            "ctypes.call_function", "mmap.__new__",
        }
    )
    if event == "import" and len(args) > 1 and isinstance(args[1], str):
        filename = args[1]
        if filename.endswith((".so", ".pyd", ".dylib")) and PROJECT_ROOT is not None:
            if Path(filename).resolve().is_relative_to(PROJECT_ROOT):
                forbidden = True
    if forbidden:
        row = {"event": event, "phase": POLICY_PHASE}
        DENIALS.append(row)
        raise ProjectExecutionDenied(event)

def sha256(raw):
    return hashlib.sha256(raw).hexdigest()

def git_object(kind, raw):
    return hashlib.sha1(kind.encode("ascii") + b" " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()

def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return {"path": str(path), "bytes": len(raw), "sha256": sha256(raw),
            "git_blob": git_object("blob", raw)}

def write_json(path, value):
    path = Path(path)
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    temporary = path.with_name(path.name + ".writing")
    with temporary.open("wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    assert path.read_bytes() == raw

def resident_peak():
    return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) * 1024

def timed(function):
    wall = time.perf_counter()
    cpu = time.process_time()
    value = function()
    return value, {"wall_seconds": time.perf_counter() - wall,
                   "cpu_seconds": time.process_time() - cpu,
                   "process_peak_rss_bytes_through_return": resident_peak()}

def safe_name(name):
    assert isinstance(name, str) and name and "\0" not in name
    path = Path(name)
    assert not path.is_absolute() and all(part not in ("", ".", "..") for part in path.parts)
    assert str(path) == name
    return name

def read_git_metadata(output):
    directory = output / "git-metadata"
    receipt = json.loads((directory / "receipt.json").read_bytes())
    assert receipt["schema"] == "heptakernel.source-only-git-metadata.v1"
    assert receipt["status"] == "PASS"
    assert receipt["python"] == identity(Path(sys.executable))
    assert receipt["git_executable"] == identity(Path(receipt["git_executable"]["path"]))
    rows = receipt["commands"]
    assert len(rows) == len(META_COMMANDS)
    for row, (name, argv) in zip(rows, META_COMMANDS, strict=True):
        assert row["name"] == name and row["argv"] == argv and row["exit_code"] == 0
        assert row["resolved_argv"] == [receipt["git_executable"]["path"], *argv[1:]]
        assert row["stdout"] == name + ".stdout"
        assert row["stderr"] == name + ".stderr"
        for field in ("stdout", "stderr"):
            raw = (directory / row[field]).read_bytes()
            assert len(raw) == row[field + "_bytes"] and sha256(raw) == row[field + "_sha256"]
    assert (directory / "object-format.stdout").read_bytes() == b"sha1\n"
    head = (directory / "head.stdout").read_text("ascii").strip()
    assert re.fullmatch(r"[0-9a-f]{40}", head)
    assert head == os.environ["GITHUB_SHA"]
    commit = (directory / "commit.stdout").read_bytes()
    tree = (directory / "tree.stdout").read_bytes()
    assert git_object("commit", commit) == head
    first = commit.split(b"\n", 1)[0]
    assert re.fullmatch(rb"tree [0-9a-f]{40}", first)
    tree_sha = first[5:].decode("ascii")
    assert git_object("tree", tree) == tree_sha
    entries = {}
    listing = (directory / "tree-list.stdout").read_bytes()
    assert listing.endswith(b"\0")
    for raw in listing[:-1].split(b"\0"):
        left, name_raw = raw.split(b"\t", 1)
        mode, kind, object_sha = left.decode("ascii").split(" ")
        name = safe_name(name_raw.decode("utf-8"))
        assert name not in entries and re.fullmatch(r"[0-9a-f]{40}", object_sha)
        entries[name] = {"mode": mode, "type": kind, "sha": object_sha}
    return entries, {"commit": head, "tree": tree_sha, "listed_leaves": len(entries),
                     "receipt": identity(directory / "receipt.json"),
                     "commit_object": identity(directory / "commit.stdout"),
                     "tree_object": identity(directory / "tree.stdout"),
                     "recursive_tree_listing": identity(directory / "tree-list.stdout")}

def source_bytes(root, name, entries):
    safe_name(name)
    path = root / name
    assert path.resolve().is_relative_to(root)
    assert not path.is_symlink() and stat.S_ISREG(path.stat().st_mode)
    row = entries[name]
    assert row["type"] == "blob" and row["mode"] in ("100644", "100755")
    raw = path.read_bytes()
    assert git_object("blob", raw) == row["sha"], name
    if name in PINS:
        assert row["sha"] == PINS[name], name
    return raw

def snapshot_sources(root, output, names, entries, snapshots):
    directory = output / "source-snapshot"
    for name in sorted(set(names)):
        raw = source_bytes(root, name, entries)
        path = directory / name
        if name in snapshots:
            assert path.read_bytes() == raw
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(raw)
            assert path.read_bytes() == raw
            snapshots[name] = {"bytes": len(raw), "sha256": sha256(raw),
                               "git_blob": entries[name]["sha"], "mode": entries[name]["mode"]}
    write_json(output / "source-snapshot-manifest.json", snapshots)

def verify_snapshots(root, output, entries, snapshots):
    for name, row in snapshots.items():
        current = source_bytes(root, name, entries)
        saved = (output / "source-snapshot" / name).read_bytes()
        assert current == saved and len(current) == row["bytes"]
        assert sha256(current) == row["sha256"] and git_object("blob", saved) == row["git_blob"]

def check_artifact_budget(output):
    files = [path for path in output.rglob("*") if path.is_file()]
    assert all(not path.is_symlink() for path in output.rglob("*"))
    total = sum(path.stat().st_size for path in files)
    assert total <= MAX_ACCEPTED_ARTIFACT_BYTES, ("artifact-budget", total)
    return {"regular_files": len(files), "bytes": total,
            "maximum_accepted_bytes": MAX_ACCEPTED_ARTIFACT_BYTES}

def module_name(path):
    return Path(path).stem

def load_host(root, relative):
    name = module_name(relative)
    assert name not in sys.modules, name
    spec = importlib.util.spec_from_file_location(name, root / relative)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    assert Path(module.__file__).resolve() == root / relative
    assert module.ROOT == root and module.native.ROOT == root
    return module

def declared_names(root, host):
    paths = host.source_paths()
    assert len(paths) == len(set(paths))
    names = []
    for path in paths:
        path = Path(path)
        assert path == path.resolve() and path.is_relative_to(root)
        names.append(safe_name(str(path.relative_to(root))))
    assert names == sorted(names)
    return names

def loaded_project_names(root):
    names = set()
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if not isinstance(filename, str):
            continue
        path = Path(filename).resolve()
        if path.is_relative_to(root):
            assert path.suffix == ".py", str(path)
            names.add(safe_name(str(path.relative_to(root))))
    return sorted(names)

def cache_observation(host):
    parser = getattr(host.native, "_dependency_import_names", None)
    if parser is None:
        return {"pure_import_parser_cache_present": False}
    info = parser.cache_info()
    return {"pure_import_parser_cache_present": True,
            "hits": info.hits, "misses": info.misses,
            "maxsize": info.maxsize, "currsize": info.currsize}

def explicit_ast_rows(root, host_relative, builder_relative):
    rows = {}
    for name in (host_relative, builder_relative):
        current = (root / name).read_bytes()
        tree = ast.parse(current, filename=str(root / name))
        rows[name] = sha256(ast.dump(tree, include_attributes=False).encode())
    return rows

def check_saved_inputs(root, prepared, inputs, entries, snapshots):
    assert set(inputs) <= set(snapshots)
    for name, row in inputs.items():
        assert set(row) == {"path", "bytes", "sha256"}
        assert row["path"] == str(root / name)
        current = source_bytes(root, name, entries)
        saved = (prepared / "inputs" / name).read_bytes()
        assert current == saved
        assert len(current) == row["bytes"] == snapshots[name]["bytes"]
        assert sha256(current) == row["sha256"] == snapshots[name]["sha256"]

def prepare_cli_binding(root, host_relative):
    tree = ast.parse((root / host_relative).read_bytes(), filename=str(root / host_relative))
    mains = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main"]
    assert len(mains) == 1
    branches = [node for node in ast.walk(mains[0]) if isinstance(node, ast.If)
                and isinstance(node.test, ast.Attribute)
                and isinstance(node.test.value, ast.Name)
                and node.test.value.id == "args" and node.test.attr == "prepare_only"]
    assert len(branches) == 1
    calls = [node for statement in branches[0].body for node in ast.walk(statement)
             if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
             and node.func.id == "prepare"]
    assert len(calls) == 1 and not calls[0].keywords and len(calls[0].args) == 1
    arg = calls[0].args[0]
    assert isinstance(arg, ast.Attribute) and isinstance(arg.value, ast.Name)
    assert arg.value.id == "args" and arg.attr == "output"
    return {"cli": ["--prepare-only", "--output", "NEW_DIRECTORY"],
            "executed_api": "prepare(Path)", "cli_branch_AST_verified": True,
            "CLI_subprocess_invocations": 0}

def source_order_checks(host, output):
    raw = host.native.SOURCE.read_bytes()
    assert host.sha(raw) == host.native.SOURCE_SHA256
    host_raw = Path(host.__file__).read_bytes()
    tree = ast.parse(host_raw, filename=host.__file__)
    functions = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                 and node.name == "source_publication_order"]
    assert len(functions) == 1
    calls = [node for node in ast.walk(functions[0]) if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Attribute) and node.func.attr == "search"]
    assert len(calls) == 1 and isinstance(calls[0].args[0], ast.Constant)
    pattern = calls[0].args[0].value
    assert pattern == rb"^\s*(?:branch|jump)\b"
    flags = calls[0].args[2]
    assert isinstance(flags, ast.Attribute) and flags.attr == "M"
    assert ast.dump(flags.value, include_attributes=False) == ast.dump(
        ast.Attribute(value=ast.Name(id="native", ctx=ast.Load()), attr="re", ctx=ast.Load()),
        include_attributes=False)
    published = {"branch": [], "jump": []}
    for number, line in enumerate(raw.splitlines(), 1):
        stripped = line.lstrip()
        for word in published:
            if stripped.startswith(word.encode() + b" "):
                assert re.search(pattern, line, re.M)
                published[word].append({"line": number, "text": line.decode("ascii")})
    assert all(published.values())
    start = raw.index(b"fn w4s_publish(")
    end = raw.index(b"\nend\n", start) + 5
    body = raw[start:end]
    assert re.search(pattern, body, re.M) is None
    actual = host.source_publication_order()
    assert actual["status"] == "SOURCE_ORDER_BOUND"
    assert actual["evidence_kind"] == "SYNTHETIC_SOURCE_ONLY"
    assert actual["native_write_order_probe"] is False
    directory = output / "source-order-fixtures"
    directory.mkdir(exist_ok=False)
    block = body.index(b"\nblock ")
    insertion = start + body.index(b"\n", block + 1) + 1
    fixtures = []
    class BytesSource:
        def __init__(self, data):
            self.data = data
        def read_bytes(self):
            return self.data
    def run_fixture(label, changed, should_reject):
        path = directory / (label + ".txt")
        path.write_bytes(changed)
        private_native = types.SimpleNamespace(SOURCE=BytesSource(changed),
            SOURCE_SHA256=host.sha(changed), re=re)
        private_globals = {"__builtins__": __builtins__, "native": private_native, "sha": host.sha}
        function = types.FunctionType(host.source_publication_order.__code__, private_globals,
                                      name="source_publication_order_fixture")
        rejected = False
        returned = None
        try:
            returned = function()
        except AssertionError:
            rejected = True
        assert rejected is should_reject, label
        if not rejected:
            assert returned["native_write_order_probe"] is False
            assert returned["evidence_kind"] == "SYNTHETIC_SOURCE_ONLY"
        fixtures.append({"name": label, "expected_rejection": should_reject,
                         "actual_rejection": rejected, "fixture": identity(path),
                         "evidence_kind": "SYNTHETIC_LEXICAL_SOURCE_BYTES_NOT_EXECUTABLE_HIA"})
    for word in ("branch", "jump"):
        line = published[word][0]["text"].encode("ascii") + b"\n"
        run_fixture("published-" + word + "-syntax-rejected-in-publisher",
                    raw[:insertion] + line + raw[insertion:], True)
    for word in ("branching", "jumping"):
        line = b"  " + word.encode() + b':u64 = const() {"value":0}\n'
        run_fixture("identifier-prefix-" + word + "-allowed",
                    raw[:insertion] + line + raw[insertion:], False)
    ready_lines = [line for line in body.splitlines(keepends=True)
                   if b"public_ready_written:u32" in line]
    assert len(ready_lines) == 1
    ready = ready_lines[0]
    changed_body = body.replace(ready, b"")
    insert_in_body = insertion - start
    changed_body = changed_body[:insert_in_body] + ready + changed_body[insert_in_body:]
    run_fixture("READY-before-payload-and-ledger-rejected",
                raw[:start] + changed_body + raw[end:], True)
    result = {"status": "SOURCE_ONLY_REGEX_AND_ORDER_CONTROLS_PASS",
              "actual_published_source": identity(host.native.SOURCE),
              "actual_helper": actual, "pattern_hex": pattern.hex(),
              "published_branch_and_jump_lines": published, "fixtures": fixtures,
              "native_write_order_probe": False, "HIA_compiler_invocations": 0,
              "C_compiler_invocations": 0, "native_component_entries": 0,
              "project_module_globals_mutated": False}
    write_json(output / "source-order-checks.json", result)
    return result

def run_component(root, output, entries, snapshots, spec, row, persist):
    global POLICY_PHASE
    name, host_relative, builder_relative, oracle_rejections = spec
    directory = output / name
    directory.mkdir(exist_ok=False)
    row.update(status="IMPORTING", host=host_relative, builder=builder_relative,
               prepare_attempts=0, prepare_returns=0, prepare_verified=0,
               verify_inputs_attempts=0, verify_inputs_returns=0,
               verify_inputs_verified=0, verification_measurements=[],
               separate_source_paths_measurements=[])
    persist()
    POLICY_PHASE = name + ":project-import"
    host = load_host(root, host_relative)
    assert Path(host.native.__file__).resolve() == root / builder_relative
    row["prepare_entrypoint"] = prepare_cli_binding(root, host_relative)
    before_cache = cache_observation(host)
    names, initial_timing = timed(lambda: declared_names(root, host))
    row["initial_fresh_source_paths"] = {
        "source_paths": names, "actual_source_file_count": len(names),
        "timing": initial_timing, "cache_before": before_cache,
        "cache_after": cache_observation(host)}
    imported = loaded_project_names(root)
    snapshot_sources(root, output, set(names) | set(imported), entries, snapshots)
    row["loaded_project_modules_at_import"] = imported
    write_json(directory / "declared-source-paths.json", names)
    row["status"] = "PREPARE_PENDING"
    persist()
    prepared = directory / "prepared"
    POLICY_PHASE = name + ":prepare-only"
    started_wall = time.perf_counter()
    started_cpu = time.process_time()
    with (directory / "prepare.stdout").open("w", encoding="utf-8") as stdout, (
            directory / "prepare.stderr").open("w", encoding="utf-8") as stderr:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            row["prepare_attempts"] += 1
            try:
                result = host.prepare(prepared)
                row["prepare_returns"] += 1
            finally:
                row["prepare_timing"] = {
                    "wall_seconds": time.perf_counter() - started_wall,
                    "cpu_seconds": time.process_time() - started_cpu,
                    "process_peak_rss_bytes_through_return_or_error": resident_peak()}
    report_path = prepared / "report.json"
    original_report = report_path.read_bytes()
    assert json.loads(original_report) == result
    assert result["schema"] == host.PREPARED and result["status"] == "PREPARED"
    assert result["host_qualified"] is False and result["model_only"] is True
    for field in ("compiler_executions", "native_entries", "native_entry_attempts",
                  "native_entry_returns", "verified_entries"):
        assert type(result[field]) is int and result[field] == 0, field
    assert result["runtime_qualified"] is False
    assert result["full_linux_acceptance"] == "HOLD"
    assert result["oracle_control_rejections"] == oracle_rejections
    inputs = result["source_inputs"]
    assert set(inputs) == set(names)
    expected_check = result["source_check"]
    assert expected_check["actual_source_file_count"] == len(inputs)
    assert set(expected_check["freshly_parsed_current_python_sources"]) == {
        host_relative, builder_relative}
    if name == "wait4":
        assert result["required_tool_source_snapshot"] == {
            key: value for key, value in inputs.items() if key.startswith("tools/")}
    row["prepare_verified"] += 1
    row["prepared_report"] = identity(report_path)
    row["prepared_model_metrics"] = result["metrics"]
    row["planned_model_cases"] = len(json.loads((prepared / "case-inventory.json").read_bytes()))
    row["pure_model_control_rejections"] = result["oracle_control_rejections"]
    row["source_check"] = expected_check
    row["actual_source_file_count"] = len(inputs)
    row["required_tool_source_count"] = sum(key.startswith("tools/") for key in inputs)
    row["status"] = "VERIFYING"
    persist()
    for index in range(1, 4):
        POLICY_PHASE = name + ":verify-inputs-" + str(index)
        verify_snapshots(root, output, entries, snapshots)
        check_saved_inputs(root, prepared, inputs, entries, snapshots)
        assert report_path.read_bytes() == original_report
        cache_before = cache_observation(host)
        measurement = {"round": index, "status": "ATTEMPTED", "cache_before": cache_before}
        row["verification_measurements"].append(measurement)
        row["verify_inputs_attempts"] += 1
        wall = time.perf_counter()
        cpu = time.process_time()
        try:
            actual_check = host.verify_inputs(prepared, inputs)
            row["verify_inputs_returns"] += 1
        finally:
            measurement.update(
                wall_seconds=time.perf_counter() - wall,
                cpu_seconds=time.process_time() - cpu,
                process_peak_rss_bytes_through_return_or_error=resident_peak())
        measurement["status"] = "RETURNED_PENDING_ASSERTIONS"
        assert actual_check == expected_check
        # These extra controller AST parses are outside the timed region.
        fresh_ast = explicit_ast_rows(root, host_relative, builder_relative)
        assert actual_check["freshly_parsed_current_python_sources"] == fresh_ast
        check_saved_inputs(root, prepared, inputs, entries, snapshots)
        verify_snapshots(root, output, entries, snapshots)
        assert report_path.read_bytes() == original_report
        row["verify_inputs_verified"] += 1
        measurement.update(status="VERIFIED", source_check=actual_check,
                           cache_after=cache_observation(host),
                           active_open_or_compile_event_counters=False,
                           denial_only_audit_hook_active=True,
                           current_and_saved_complete_byte_checks=True,
                           two_fresh_host_key_ASTs_required_by_unchanged_function=True,
                           controller_additional_fresh_key_ASTs_outside_timing=2)
        current_names, split_timing = timed(lambda: declared_names(root, host))
        assert set(current_names) == set(inputs)
        row["separate_source_paths_measurements"].append({
            "round": index, "timing": split_timing, "source_paths": current_names,
            "actual_source_file_count": len(current_names),
            "fresh_candidate_existence_resolution": True,
            "cache_after": cache_observation(host)})
        write_json(directory / ("measurement-" + str(index) + ".json"), measurement)
        persist()
    if name == "wait4":
        POLICY_PHASE = "wait4:source-order-controls"
        order = source_order_checks(host, directory)
        assert order["actual_helper"] == result["source_publication_order"]
        row["source_order_controls"] = identity(directory / "source-order-checks.json")
    snapshot_sources(root, output, loaded_project_names(root), entries, snapshots)
    verify_snapshots(root, output, entries, snapshots)
    check_saved_inputs(root, prepared, inputs, entries, snapshots)
    assert report_path.read_bytes() == original_report
    assert row["verify_inputs_attempts"] == row["verify_inputs_returns"] == row["verify_inputs_verified"] == 3
    row["prepared_report_after"] = identity(report_path)
    assert row["prepared_report_after"] == row["prepared_report"]
    row["artifact_budget_after_component"] = check_artifact_budget(output)
    row["status"] = "SOURCE_ONLY_PASS"
    persist()

def main():
    global POLICY_PHASE, PROJECT_ROOT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--timeout-seconds", type=int, default=600)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    output = args.output.resolve()
    assert Path(__file__).resolve() == root / CONTROLLER
    assert output.is_dir() and not output.is_relative_to(root)
    assert not (output / "report.json").exists()
    assert not (output / "source-snapshot").exists()
    assert 1 <= args.timeout_seconds <= 600
    started_wall = time.perf_counter()
    started_cpu = time.process_time()
    report = {
        "schema": "heptakernel.wait-family-source-only-ci.v1",
        "status": "STARTED", "output": str(output), "source_root": str(root),
        "source_only": True, "host_qualified": False, "runtime_qualified": False,
        "full_linux_acceptance": "HOLD", "HIA_compiler_invocations": 0,
        "C_compiler_invocations": 0, "native_component_entries": 0,
        "local_execution126_started": False, "local_formatter_UNKNOWN_resolved": False,
        "CI_timing_qualifies_local_runtime_budget": False,
        "composition_six_source_baseline": COMPOSITION_BASE,
        "wait4_four_source_baseline": WAIT4_FOUR_SOURCE_BASE,
        "wait4_support_baseline": WAIT4_SUPPORT_BASE,
        "wait4_support_baseline_tree": WAIT4_SUPPORT_TREE,
        "reference_workflow_blob": REFERENCE_WORKFLOW_BLOB,
        "planned_verify_inputs_calls_per_component": 3,
        "components": {spec[0]: {"status": "NOT_RUN"} for spec in COMPONENTS},
        "active_open_or_compile_event_counters": False,
        "active_component": None,
        "deadline_seconds": args.timeout_seconds,
        "artifact_maximum_accepted_bytes": MAX_ACCEPTED_ARTIFACT_BYTES,
        "stdlib_bootstrap": {
            "ctypes_imported_before_denial_hook": True,
            "reason": "CPython ctypes initializes its standard-library PyDLL(None)",
            "repository_modules_imported_during_bootstrap": False,
            "claim_of_no_machine_code_in_Python_or_stdlib": False,
            "ctypes_module": identity(Path(ctypes.__file__)),
        },
    }
    entries = None
    snapshots = {}
    python_before = None
    def persist():
        report["audit_denials"] = list(DENIALS)
        report["expected_synthetic_denial_probes"] = list(EXPECTED_PROBES)
        write_json(output / "report.json", report)
    def deadline(signum, frame):
        raise TimeoutError("source-only controller wall deadline exceeded")
    signal.signal(signal.SIGALRM, deadline)
    signal.setitimer(signal.ITIMER_REAL, args.timeout_seconds)
    try:
        assert sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 12)
        assert __debug__ and not sys.flags.optimize
        assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
        assert os.environ["GITHUB_REPOSITORY"] == REPOSITORY
        assert os.environ["GITHUB_REF"] == OWNER_REF
        assert os.environ["GITHUB_EVENT_NAME"] == "push"
        assert os.environ["GITHUB_WORKFLOW_SHA"] == os.environ["GITHUB_SHA"]
        assert os.environ["GITHUB_WORKFLOW_REF"] == REPOSITORY + "/" + WORKFLOW + "@" + OWNER_REF
        assert re.fullmatch(r"[0-9a-f]{40}", os.environ["GITHUB_SHA"])
        allowed = sorted(os.sched_getaffinity(0))
        assert allowed
        os.sched_setaffinity(0, {allowed[0]})
        assert os.sched_getaffinity(0) == {allowed[0]}
        resource.setrlimit(resource.RLIMIT_AS, (2 * 1024 * MIB,) * 2)
        resource.setrlimit(resource.RLIMIT_FSIZE, (32 * MIB,) * 2)
        python_before = identity(Path(sys.executable))
        os_release = Path("/etc/os-release").read_bytes()
        assert b'ID=ubuntu\n' in b"\n" + os_release
        assert b'VERSION_ID="24.04"\n' in b"\n" + os_release
        report["runtime"] = {
            "python": python_before, "version": sys.version,
            "implementation": sys.implementation.name,
            "flags": {"isolated": sys.flags.isolated, "no_site": sys.flags.no_site,
                      "dont_write_bytecode": sys.dont_write_bytecode, "optimize": sys.flags.optimize},
            "uname": list(os.uname()), "allowed_CPUs_before": allowed,
            "selected_CPU": allowed[0], "effective_CPUs": sorted(os.sched_getaffinity(0)),
            "address_space_limit_bytes": 2 * 1024 * MIB,
            "individual_file_limit_bytes": 32 * MIB,
            "os_release_sha256": sha256(os_release),
            "runner_image": {key: os.environ.get(key) for key in ("ImageOS", "ImageVersion")},
        }
        (output / "os-release.raw").write_bytes(os_release)
        report["github_context"] = {key: os.environ[key] for key in (
            "GITHUB_REPOSITORY", "GITHUB_REF", "GITHUB_SHA", "GITHUB_WORKFLOW_SHA",
            "GITHUB_WORKFLOW_REF", "GITHUB_EVENT_NAME", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT")}
        PROJECT_ROOT = root
        sys.addaudithook(audit_hook)
        POLICY_PHASE = "synthetic-audit-denial-probes"
        for event in ("subprocess.Popen", "ctypes.dlopen", "os.system", "mmap.__new__"):
            before = len(DENIALS)
            try:
                sys.audit(event, "SYNTHETIC_EVENT_NO_OPERATION")
            except ProjectExecutionDenied:
                assert len(DENIALS) == before + 1
                EXPECTED_PROBES.append(dict(DENIALS[-1]))
            else:
                raise AssertionError(("audit-event-not-denied", event))
        POLICY_PHASE = "published-source-binding"
        entries, binding = read_git_metadata(output)
        report["current_checkout_binding"] = binding
        snapshot_sources(root, output, set(PINS) | {CONTROLLER, WORKFLOW}, entries, snapshots)
        report["controller_git_object"] = dict(snapshots[CONTROLLER])
        report["workflow_git_object"] = dict(snapshots[WORKFLOW])
        persist()
        for spec in COMPONENTS:
            report["active_component"] = spec[0]
            row = report["components"][spec[0]]
            run_component(root, output, entries, snapshots, spec, row, persist)
        report["active_component"] = None
        assert DENIALS == EXPECTED_PROBES
        assert all(row["status"] == "SOURCE_ONLY_PASS" for row in report["components"].values())
        report["status"] = "SOURCE_ONLY_PASS"
    except BaseException as error:
        terminal = "TIMEOUT" if isinstance(error, TimeoutError) else "FAIL"
        report.update(status=terminal, error=repr(error), traceback=traceback.format_exc(),
                      failed_phase=POLICY_PHASE)
        active = report["active_component"]
        if active is not None:
            row = report["components"][active]
            if row["status"] != "SOURCE_ONLY_PASS":
                row["state_before_failure"] = row["status"]
                row["status"] = terminal
        traceback.print_exc(file=sys.stderr)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        POLICY_PHASE = "final-byte-preservation"
        if entries is not None and snapshots:
            try:
                verify_snapshots(root, output, entries, snapshots)
                report["final_source_preservation"] = {
                    "status": "PASS", "complete_snapshotted_files": len(snapshots),
                    "controller_and_workflow_included": CONTROLLER in snapshots and WORKFLOW in snapshots}
            except BaseException as error:
                report["final_source_preservation"] = {
                    "status": "FAIL", "error": repr(error), "traceback": traceback.format_exc()}
                if report["status"] == "SOURCE_ONLY_PASS":
                    report["status"] = "FAIL"
        else:
            report["final_source_preservation"] = {"status": "NOT_RUN"}
        if python_before is not None:
            try:
                python_after = identity(Path(sys.executable))
                assert python_after == python_before
                report["python_after"] = python_after
            except BaseException as error:
                report["python_after_error"] = repr(error)
                if report["status"] == "SOURCE_ONLY_PASS":
                    report["status"] = "FAIL"
        try:
            report["artifact_budget_before_final_report"] = check_artifact_budget(output)
        except BaseException as error:
            report["artifact_budget_error"] = repr(error)
            if report["status"] == "SOURCE_ONLY_PASS":
                report["status"] = "FAIL"
        report.update(wall_seconds=time.perf_counter() - started_wall,
                      cpu_seconds=time.process_time() - started_cpu,
                      process_peak_rss_bytes=resident_peak(),
                      audit_denials=list(DENIALS),
                      expected_synthetic_denial_probes=list(EXPECTED_PROBES))
        try:
            persist()
        except BaseException as error:
            print(json.dumps({"status": "EVIDENCE_WRITE_FAILURE", "error": repr(error),
                              "prior_status": report["status"],
                              "HIA_compiler_invocations": 0, "C_compiler_invocations": 0,
                              "native_component_entries": 0}), file=sys.stderr, flush=True)
            return 2
    print(json.dumps({"status": report["status"], "report": str(output / "report.json"),
                      "HIA_compiler_invocations": 0, "C_compiler_invocations": 0,
                      "native_component_entries": 0, "full_linux_acceptance": "HOLD"},
                     sort_keys=True), flush=True)
    return 0 if report["status"] == "SOURCE_ONLY_PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())

