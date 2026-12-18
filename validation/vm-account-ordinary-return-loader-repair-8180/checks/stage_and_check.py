#!/usr/bin/env python3
"""Pure source/data check of the ordinary constant-loader repair.

No proof, Analyzer, decoder, objdump, compiler, linker, native or guest entry is
invoked. New source aliases and the pending analysis-only request are written
create-only; all historical task files are checked byte for byte.
"""
from __future__ import annotations
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
from types import FunctionType

if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")
BASE = Path("/tmp/heptakernel-8180-boot101-callers-50274393089-01")
TASK = BASE / "task"
SOURCES = BASE / "sources"
RECOVERY = TASK / "analysis-recovery-02"
CHECKS = RECOVERY / "checks"
MAX_FILE = 64 * 1024 * 1024
MAX_ALL = 128 * 1024 * 1024
EXPECTED_PAYLOAD = "cb9364afba27af408c219b1eb55fd4978f3ee7b1"
CONSTANTS = (
    "ORIGINAL_EXIT_CHECKER_BLOB", "ORIGINAL_ANALYZER_BLOB",
    "CAPTURE_TEXT_SHA256", "SAVED", "GPRS", "REG64",
)

def need(value, message):
    if not value:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def exact(raw, row):
    need(identity(raw) == {k: row[k] for k in ("bytes", "sha256", "git_blob")}, "exact complete bytes")

def read(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink(), "canonical path")
    a = path.lstat()
    need(stat.S_ISREG(a.st_mode) and 0 <= a.st_size <= MAX_FILE, "bounded ordinary file")
    raw = path.read_bytes()
    b = path.lstat()
    need(len(raw) == a.st_size and all(getattr(a, k) == getattr(b, k) for k in
         ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")), "stable complete read")
    return raw, stat.S_IMODE(b.st_mode)

def create(path, raw):
    need(type(raw) is bytes and len(raw) <= MAX_FILE, "bounded new bytes")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    need(path.parent.resolve(strict=True) == path.parent and not path.exists(), "fresh canonical target")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        need(out.write(raw) == len(raw), "complete new write")
        out.flush()
        os.fsync(out.fileno())
    need(read(path) == (raw, 0o600), "new whole readback")

def pin_files(root, rows, default_mode=None):
    seen = {}
    for name, row in rows.items():
        raw, mode = read(root / name)
        exact(raw, row)
        wanted = row.get("mode", default_mode)
        need(wanted is None or mode == wanted, "exact input mode")
        seen[name] = {**identity(raw), "mode": mode}
    actual = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
    need(actual == set(rows), "whole root set")
    return seen

def historical_task():
    seen = {}
    for path in sorted(TASK.rglob("*")):
        if path.is_relative_to(RECOVERY):
            continue
        need(not path.is_symlink(), "historical task symlinks forbidden")
        if path.is_file():
            raw, mode = read(path)
            seen[path.relative_to(TASK).as_posix()] = {**identity(raw), "mode": mode}
    return seen

def definitions(raw):
    text = raw.decode() if isinstance(raw, bytes) else raw
    tree = ast.parse(text)
    return {n.name: ast.get_source_segment(text, n) for n in tree.body
            if isinstance(n, (ast.FunctionDef, ast.ClassDef))}

def apply_once(text, before, after):
    need(text.count(before) == 1, "unique whole context")
    return text.replace(before, after, 1)

def binding_assignment(raw):
    text = raw.decode() if isinstance(raw, bytes) else raw
    rows = [n for n in ast.parse(text).body if isinstance(n, ast.Assign)
            and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
            and n.targets[0].id == "ACTUAL_BINDING"]
    need(len(rows) == 1, "one actual-binding assignment")
    return ast.literal_eval(rows[0].value)

def load_originals(row, name):
    raw = row["raw"].encode()
    exact(raw, row)
    ns = {"__name__": name, "__file__": str(SOURCES / row.get("path", "core.py.in")), "__package__": None}
    exec(compile(raw, ns["__file__"], "exec", dont_inherit=True), ns)
    root, raws = ns["fixed_inputs"](SOURCES)
    modules = ns["load_original_modules"](root, raws, TASK / "tool.snapshot")
    need(len(raws) == 31 and modules[-1]["recorded_decoder_path_queries"] == [], "loader only, no decoder request")
    return ns, raws, modules

def whole_charge(p):
    names = set(p["system_files"])
    for root in p["roots"].values():
        for path in Path(root).rglob("*"):
            need(not path.is_symlink(), "whole roots have no symlinks")
            if path.is_file():
                names.add(str(path))
    total = 0
    for name in sorted(names):
        raw, _ = read(Path(name))
        total += len(raw)
    need(total <= MAX_ALL, "whole128MiB")
    return {"physical_files": len(names), "physical_bytes": total,
            "maximum_total_bytes": MAX_ALL, "all_files_fully_read": True}

def run():
    os.umask(0o077)
    need(sys.version_info[:3] == (3, 13, 5), "fixed current Python")
    os.chmod(Path(__file__), 0o600)
    os.chmod(CHECKS / "stage-inputs.json", 0o600)
    payload_raw = read(CHECKS / "stage-inputs.json")[0]
    need(identity(payload_raw)["git_blob"] == EXPECTED_PAYLOAD, "frozen whole check payload")
    data = json.loads(payload_raw)
    p = json.loads(data["plan"]["raw"])
    exact(data["plan"]["raw"].encode(), data["plan"])
    old_rows = {r["path"]: r for r in data["originals41"]}
    old_snapshot = pin_files(SOURCES, old_rows, 0o600)
    original_snapshot = pin_files(Path(p["roots"]["setup"]), p["original175"])
    history_before = historical_task()
    for name, row in p["system_files"].items():
        raw, mode = read(Path(name))
        exact(raw, row)
        need(mode == row["mode"], "actual system mode")
    observation_before = {}
    for name, row in p["observation_payloads"].items():
        raw, mode = read(TASK / "observation" / row["path"])
        exact(raw, row)
        need(mode == row["mode"], "original observation mode")
        observation_before[name] = {**identity(raw), "mode": mode}

    for row in data["new_sources"]:
        raw = row["raw"].encode()
        exact(raw, row)
        create(SOURCES / row["path"], raw)
    create(RECOVERY / "entry.py", data["entry"]["raw"].encode())
    create(RECOVERY / "plan.json", data["plan"]["raw"].encode())
    create(CHECKS / "source-relation.json", data["narrow_relation"]["raw"].encode())
    create(CHECKS / "analysis-only-source-relation.json", data["entry_relation"]["raw"].encode())

    core, enclosing, bound = data["new_sources"]
    for row in (*data["new_sources"], data["entry"]):
        exact(row["raw"].encode(), row)
        ast.parse(row["raw"], filename=row["path"])
    narrow = json.loads(data["narrow_relation"]["raw"])
    for patch, baseline, candidate in zip(narrow["patches"],
            (data["baseline_core"], data["baseline_encloser"]), (core, enclosing)):
        need(apply_once(baseline["raw"], patch["before"], patch["after"]) == candidate["raw"], "whole forward")
        need(apply_once(candidate["raw"], patch["after"], patch["before"]) == baseline["raw"], "whole inverse")
    base_defs = definitions(data["baseline_core"]["raw"])
    new_defs = definitions(core["raw"])
    need(base_defs.keys() == new_defs.keys(), "core definitions preserved")
    changed = [n for n in base_defs if base_defs[n] != new_defs[n]]
    need(changed == ["load_original_modules"], "only original namespace loader definition changes")
    need(definitions(data["baseline_encloser"]["raw"]) == definitions(enclosing["raw"]), "all enclosing definitions exact")
    need(definitions(enclosing["raw"]) == definitions(bound["raw"]), "bound definitions exact")
    need(binding_assignment(core["raw"]) is None and binding_assignment(enclosing["raw"]) is None, "unbound templates retain None")
    binding = binding_assignment(bound["raw"])
    need(binding["context_binding"] == p["seven_inputs"], "same seven actual slots")
    need(binding["observer"]["payloads"] == {
        name: {k: r[k] for k in ("bytes", "sha256", "git_blob", "mode")}
        for name, r in p["observation_payloads"].items()}, "same four observed slots")

    entry_relation = json.loads(data["entry_relation"]["raw"])
    e = entry_relation["entry"]
    restored = data["baseline_entry"]["raw"]
    for patch in e["patches"]:
        restored = apply_once(restored, patch["before"], patch["after"])
    need(restored == data["entry"]["raw"], "whole entry forward")
    for patch in reversed(e["patches"]):
        restored = apply_once(restored, patch["after"], patch["before"])
    need(restored == data["baseline_entry"]["raw"], "whole entry inverse")
    eb = entry_relation["encloser_binding"]
    need(apply_once(enclosing["raw"], eb["before"], eb["after"]) == bound["raw"], "single binding forward")
    need(apply_once(bound["raw"], eb["after"], eb["before"]) == enclosing["raw"], "single binding inverse")
    need(entry_relation["plan"]["whole_before"] == data["baseline_plan"]["raw"]
         and entry_relation["plan"]["whole_after"] == data["plan"]["raw"], "whole plans retained")
    entry_tree = ast.parse(data["entry"]["raw"])
    need(sum(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
             and isinstance(n.func.value, ast.Name) and n.func.value.id == "subprocess"
             and n.func.attr == "Popen" for n in ast.walk(entry_tree)) == 1, "one bounded Python child site")
    need("worker" not in definitions(data["entry"]["raw"]), "observer worker removed")
    need(not any(isinstance(n, ast.Attribute) and n.attr == "observe_saved_suffix" for n in ast.walk(entry_tree)),
         "no observer call in analysis-only entry")

    old_ns, old_raws, old_modules = load_originals(data["baseline_core"], "_ordinary_loader_baseline")
    new_ns, new_raws, new_modules = load_originals(core, "_ordinary_loader_repaired")
    need(old_raws == new_raws, "same31 original sources")
    helper_raw = new_raws[new_ns["RETURN_PATH"]]
    helper_text = helper_raw.decode()
    assignments = [n for n in ast.parse(helper_text).body if isinstance(n, ast.Assign)
        and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
        and n.targets[0].id in CONSTANTS]
    need({n.targets[0].id for n in assignments} == set(CONSTANTS), "all6 original data declarations")
    values = {n.targets[0].id: ast.literal_eval(n.value) for n in assignments}
    old_ordinary, new_ordinary = old_modules[3], new_modules[3]
    need(all(not hasattr(old_ordinary, name) for name in CONSTANTS), "baseline missing constants reproduced without invoking predicates")
    need(all(getattr(new_ordinary, name) == values[name] for name in CONSTANTS), "all6 exact original values loaded")
    old_funcs = {n: v for n, v in vars(old_ordinary).items() if isinstance(v, FunctionType)}
    new_funcs = {n: v for n, v in vars(new_ordinary).items() if isinstance(v, FunctionType)}
    need(old_funcs.keys() == new_funcs.keys(), "same ordinary function set")
    need(all(old_funcs[n].__code__.co_code == new_funcs[n].__code__.co_code
         and old_funcs[n].__code__.co_names == new_funcs[n].__code__.co_names for n in old_funcs),
         "ordinary predicate bytecode and name operands unchanged")
    need(new_modules[-1]["ordinary_return"]["constant_assignments"] == sorted(CONSTANTS), "loader receipt exact6")
    for ns in (old_ns, new_ns):
        need(ns["ACTUAL_BINDING"] is None, "core template remains source-only")
    final_sources = pin_files(SOURCES, {r["path"]: r for r in p["checkout_sources"]}, 0o600)
    need(all(final_sources[name] == row for name, row in old_snapshot.items()), "all41 old sources unchanged")
    need(pin_files(Path(p["roots"]["setup"]), p["original175"]) == original_snapshot, "all175 originals unchanged")
    need(historical_task() == history_before, "entire prior failed task unchanged")
    for name, row in p["system_files"].items():
        raw, mode = read(Path(name)); exact(raw, row)
        need(mode == row["mode"], "system unchanged after loader check")

    report = {
        "schema": "heptakernel.ordinary-return-loader-source-data-check.v1",
        "status": "PASS", "blocking_findings": [],
        "method": identity(read(Path(__file__))[0]), "input_payload": identity(payload_raw),
        "core": {k: core[k] for k in ("path", "bytes", "sha256", "git_blob")},
        "encloser": {k: enclosing[k] for k in ("path", "bytes", "sha256", "git_blob")},
        "bound_encloser": {k: bound[k] for k in ("path", "bytes", "sha256", "git_blob")},
        "entry": {k: data["entry"][k] for k in ("path", "bytes", "sha256", "git_blob")},
        "plan": identity(data["plan"]["raw"].encode()),
        "syntax": {"four_complete_candidates": "PASS", "python_version": sys.version},
        "core_definition_count": len(base_defs), "changed_core_definitions": changed,
        "unchanged_encloser_definition_count": len(definitions(enclosing["raw"])),
        "whole_narrow_inverses": 2, "entry_whole_context_inverses": len(e["patches"]),
        "bound_literal_inverse": True,
        "ordinary_helper": identity(helper_raw),
        "six_original_assignments": [
            {"name": n.targets[0].id, "source": ast.get_source_segment(helper_text, n),
             "literal_value": values[n.targets[0].id]} for n in assignments],
        "baseline_has_none_of_selected_constants": True,
        "repaired_namespace_exact_original_values": True,
        "ordinary_complete_predicate_names": sorted(new_funcs),
        "ordinary_predicate_bytecode_unchanged": True,
        "original_inputs": {"count": len(original_snapshot),
            "bytes": sum(r["bytes"] for r in original_snapshot.values()), "all_modes_and_bytes_rechecked": True},
        "source_aliases": {"count": len(final_sources),
            "bytes": sum(r["bytes"] for r in final_sources.values()), "old41_unchanged": True},
        "prior_task_files_unchanged": len(history_before), "original_four_payloads": observation_before,
        "actual_system_file_count": len(p["system_files"]),
        "whole_budget_before_report": whole_charge(p),
        "calls": {"original_source_namespace_loads": 2, "prove": 0, "Analyzer": 0,
                  "decoder": 0, "objdump": 0, "compiler": 0, "linker": 0, "native": 0, "guest": 0},
        "actual_repaired_analysis": None, "prior_caller_result": "FAIL remains unchanged",
        "execution_scope": "Syntax and original constant namespace only; no proof or runtime claim"
    }
    create(CHECKS / "report.json", (json.dumps(report, sort_keys=True, indent=2) + "\n").encode())
    final_budget = whole_charge(p)
    print(json.dumps({"status": "PASS", "report": identity(read(CHECKS / "report.json")[0]),
        "whole_budget_after_report": final_budget, "actual_repaired_analysis": None}, sort_keys=True), flush=True)

if __name__ == "__main__":
    run()
