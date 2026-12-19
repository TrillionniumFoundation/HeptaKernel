# SPDX-License-Identifier: MIT
"""One bounded new saved-relation observation. No prior producer is called."""
import ast
import builtins
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import stat
import sys
import time
import traceback
import types

ROOT = Path("/tmp/heptakernel-8180-f10-callee-compose-l-02")
INPUTS, OUT = ROOT / "inputs", ROOT / "data-01"
PLAN_PATH = ROOT / "input-plan.json"
RELATIONS = ("f10", "f11", "f11_pre", "f11_raw", "f12", "f12_pre",
             "f12_prefix", "f12_suffix", "f12_tail", "helper")
EXPECTED_ROLES = (set(RELATIONS) | {"object", "source", "empty_stderr", "module",
                 "module_revision", "module_source_peer"} |
                 {r + "_original" for r in RELATIONS} |
                 {r + "_stdout" for r in RELATIONS} |
                 {r + "_peer_" + k for r in ("f10", "f11", "f12")
                  for k in ("result", "original", "stdout")})
MODULE_PIN = {"bytes": 45752, "sha256": "6bc2b393f98439d51eac5b05f081347480817c2a5fc54ff8cfe48d6890937619",
              "git_blob": "edf5a4c565f402ad67255017ba0a9b705d3670ae"}
OBJECT_PIN = {"bytes": 73120, "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
              "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"}
HIA_PIN = {"bytes": 85613, "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
           "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"}
EMPTY_PIN = {"bytes": 0, "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
             "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"}
MODULE_DEFINITIONS = (
    "need", "data_identity", "only", "const", "var", "expr", "ptr",
    "validate_expression", "substitute_expression", "substituted_conditions",
    "interval", "translated", "disjoint", "check_caller", "check_f11_cases",
    "check_f12_cases", "bytes_identity", "full_raw_index", "memory_destinations",
    "check_f11_footprint", "check_nested_helper", "check_f12_footprint",
    "parent_frame_derivation", "compose_saved_relations")
MAX_INPUT_TOTAL, MAX_FILE = 32 * 1024 * 1024, 8 * 1024 * 1024
MAX_HOST, MAX_REPORT = 64 * 1024 * 1024, 8 * 1024 * 1024
START_NS = time.monotonic_ns()
WORK_END, HARD_END = time.monotonic() + 45, time.monotonic() + 60


class Refusal(Exception):
    pass


def need(value, label):
    if not value:
        raise Refusal(label)


def checkpoint(retaining=False):
    need(time.monotonic() < (HARD_END - 1 if retaining else WORK_END),
         "absolute work/preservation deadline")


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") +
                                     b"\0" + raw).hexdigest()}


def trio(value):
    need(type(value) is dict, "identity envelope")
    result = {k: value[k] for k in ("bytes", "sha256", "git_blob")}
    need(type(result["bytes"]) is int and 0 <= result["bytes"] <= MAX_HOST, "identity size")
    for key, size in (("sha256", 64), ("git_blob", 40)):
        text = result[key]
        need(type(text) is str and len(text) == size and
             all(c in "0123456789abcdef" for c in text), "identity hex")
    return result


def exact(left, right):
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return left.keys() == right.keys() and all(exact(left[k], right[k]) for k in left)
    if type(left) is list:
        return len(left) == len(right) and all(exact(a, b) for a, b in zip(left, right))
    return left == right


def unique_pairs(pairs):
    out = {}
    for key, value in pairs:
        need(key not in out, "duplicate JSON key")
        out[key] = value
    return out


def reject_constant(text):
    raise Refusal("nonfinite JSON token")


def reject_float(text):
    raise Refusal("noninteger token in relation/plan JSON")


def parse_json(raw, metadata=False):
    need(type(raw) is bytes and len(raw) <= MAX_FILE, "whole bounded JSON")
    return json.loads(raw.decode("ascii"), object_pairs_hook=unique_pairs,
                      parse_float=Decimal if metadata else reject_float,
                      parse_constant=reject_constant)


def get_path(value, path):
    need(type(path) is list and len(path) <= 16, "finite literal metadata path")
    for part in path:
        if type(part) is str:
            need(type(value) is dict and part in value, "required saved object field")
        else:
            need(type(part) is int and type(value) is list and 0 <= part < len(value),
                 "required saved list element")
        value = value[part]
    return value


def matches(value, conditions):
    need(type(conditions) is list and len(conditions) <= 48, "finite metadata checks")
    for check in conditions:
        need(set(check) == {"path", "value"}, "metadata check shape")
        need(exact(get_path(value, check["path"]), check["value"]), "fixed saved metadata")


def stat_data(info):
    return {k: str(getattr(info, k)) for k in
            ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size",
             "st_mtime_ns", "st_ctime_ns")}


def no_symlink_components(path):
    need(path.is_absolute() and ".." not in path.parts, "absolute fixed path")
    for part in reversed((path,) + tuple(path.parents)):
        need(not stat.S_ISLNK(part.lstat().st_mode), "symlink path component")


def private_dir(path):
    no_symlink_components(path)
    info = path.lstat()
    need(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700,
         "dedicated private directory")


def read_whole(path, expected=None, mode=0o600, cap=MAX_FILE, retaining=False):
    checkpoint(retaining)
    no_symlink_components(path)
    first = path.lstat()
    need(stat.S_ISREG(first.st_mode) and first.st_nlink == 1, "regular single-link input")
    need(stat.S_IMODE(first.st_mode) == mode and 0 <= first.st_size <= cap,
         "input mode and whole bound")
    if expected is not None:
        need(first.st_size == trio(expected)["bytes"], "exact input byte size")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        need(stat_data(os.fstat(descriptor)) == stat_data(first), "stable opened input")
        chunks, remaining = [], first.st_size
        while remaining:
            checkpoint(retaining)
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            need(chunk, "nontruncated whole input")
            chunks.append(chunk)
            remaining -= len(chunk)
        need(os.read(descriptor, 1) == b"", "whole EOF")
        raw = b"".join(chunks)
        after_fd = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    need(stat_data(first) == stat_data(after_fd) == stat_data(path.lstat()),
         "stable before/descriptor/after stats")
    value = identity(raw)
    if expected is not None:
        need(value == trio(expected), "whole bytes/SHA256/Git")
    return raw, {"path": str(path), **value, "stat": stat_data(first)}


def json_bytes(value):
    def visit(item, depth=0):
        need(depth <= 256, "output depth")
        if type(item) is dict:
            for key, child in item.items():
                need(type(key) is str, "output key")
                visit(child, depth + 1)
        elif type(item) in (list, tuple):
            for child in item:
                visit(child, depth + 1)
        else:
            need(type(item) in (str, int, bool, type(None)), "exact output primitive")
    visit(value)
    raw = (json.dumps(value, sort_keys=True, ensure_ascii=True, indent=2,
                      allow_nan=False) + "\n").encode("ascii")
    need(len(raw) <= MAX_REPORT, "whole output cap")
    return raw


def write_new(name, value, retaining=False):
    checkpoint(retaining)
    need(type(name) is str and "/" not in name and name.endswith(".json"), "fixed output leaf")
    raw, path = json_bytes(value), OUT / name
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        view = memoryview(raw)
        while view:
            checkpoint(retaining)
            n = os.write(descriptor, view)
            need(n > 0, "complete exclusive output write")
            view = view[n:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    back, receipt = read_whole(path, identity(raw), retaining=retaining)
    need(back == raw, "whole output readback")
    return receipt


def validate_plan(plan):
    need(type(plan) is dict and set(plan) == {
        "schema", "name", "inputs", "producer_contracts", "independent_reviews",
        "host_files", "local_negative_controls", "total_input_bytes"}, "exact frozen plan")
    need(plan["schema"] == "heptakernel.f10-callee-observer-input-plan.v1" and
         plan["name"] == "fixed-first-f10-callee-composition", "fixed plan schema/name")
    entries = plan["inputs"]
    need(type(entries) is list and len(entries) == len(EXPECTED_ROLES) == 45,
         "exact 45 saved input files")
    table = {}
    for entry in entries:
        need(type(entry) is dict and set(entry) == {
            "role", "filename", "bytes", "sha256", "git_blob", "format"}, "fixed input entry")
        role = entry["role"]
        need(role in EXPECTED_ROLES and role not in table and
             entry["filename"] == role + ".data", "fixed input role/path")
        need(entry["format"] in ("json", "text", "bytes") and
             trio(entry)["bytes"] <= MAX_FILE, "bounded input format")
        table[role] = entry
    need(set(table) == EXPECTED_ROLES, "complete exact saved roles")
    total = sum(entry["bytes"] for entry in entries)
    need(type(plan["total_input_bytes"]) is int and total == plan["total_input_bytes"]
         and total <= MAX_INPUT_TOTAL, "bounded exact aggregate saved bytes")
    need(trio(table["module"]) == MODULE_PIN and trio(table["object"]) == OBJECT_PIN
         and trio(table["source"]) == HIA_PIN and
         trio(table["empty_stderr"]) == EMPTY_PIN, "fixed module/HIA/object/empty stream")
    need(plan["local_negative_controls"] == [
        "f11_count_minus_one_replaced_by_count",
        "complete_parent_incoming_return_omitted",
        "nested_f39_private_write_cell_omitted"], "three finite predicate controls")
    need(len(plan["producer_contracts"]) == 10 and
         {c["data_role"] for c in plan["producer_contracts"]} == set(RELATIONS),
         "all ten original successful producer bindings")
    need(len(plan["independent_reviews"]) == 3 and
         {c["data_role"] for c in plan["independent_reviews"]} == {"f10", "f11", "f12"},
         "all three independent actual review bindings")
    host = plan["host_files"]
    need(type(host) is list and len(host) == 4 and
         {v["role"] for v in host} == {"python", "bash", "env", "timeout"}, "four host pins")
    for entry in host:
        need(type(entry) is dict and set(entry) == {
            "role", "path", "mode", "bytes", "sha256", "git_blob"}, "host pin entry")
        need(type(entry["mode"]) is int and 0 <= entry["mode"] <= 0o777 and
             0 < trio(entry)["bytes"] <= MAX_HOST, "bounded host binary pin")
    need(Path(sys.executable).resolve() ==
         Path(next(x["path"] for x in host if x["role"] == "python")),
         "actual interpreter fixed whole input")
    return table


def check_terminal(terminal, expected_chunk):
    need(type(terminal) is dict and terminal.get("chunk_id") == expected_chunk and
         type(terminal.get("exit_code")) is int and terminal["exit_code"] == 0 and
         "session_id" not in terminal, "original completed exit-zero terminal")
    return {"chunk_id": expected_chunk, "exit_code": 0}


def check_streams(record, spec, raw, table, data):
    stdout_role = spec["stdout_role"]
    out = get_path(record, spec["stdout_path"])
    err = get_path(record, spec["stderr_path"])
    need(trio(out) == trio(table[stdout_role]) and trio(err) == EMPTY_PIN
         and raw["empty_stderr"] == b"", "whole original stdio identities")
    if spec["stdout_text_key"] is not None:
        need(out[spec["stdout_text_key"]] == raw[stdout_role].decode("ascii"),
             "whole original stdout text")
    summary = parse_json(raw[stdout_role], metadata=True)
    need(summary["status"] == data["status"] and
         trio(summary[spec["summary_identity_key"]]) == trio(table[spec["result_role"]]),
         "original summary/result binding")
    matches(summary, spec["summary_checks"])
    return {"stdout": trio(table[stdout_role]), "stderr": EMPTY_PIN,
            "summary_status": summary["status"]}


def bind_producers(plan, raw, docs, table):
    receipts = []
    for spec in plan["producer_contracts"]:
        checkpoint()
        role = spec["data_role"]
        need(spec["original_role"] == role + "_original" and
             spec["stdout_role"] == role + "_stdout" and spec["result_role"] == role,
             "original exact role binding")
        original = docs[spec["original_role"]]
        need(original["schema"] == spec["original_schema"], "exact original schema")
        matches(original, spec["original_checks"])
        record = get_path(original, spec["record_path"])
        terminal = check_terminal(get_path(record, spec["terminal_path"]), spec["terminal_chunk"])
        need(trio(get_path(record, spec["result_path"])) == trio(table[role]),
             "producer whole result identity")
        need(trio(get_path(original, spec["source_path"])) == trio(spec["producer_source"]),
             "historical producer source identity")
        stream = check_streams(record, spec, raw, table, docs[role])
        receipts.append({"data_role": role, "original": trio(table[spec["original_role"]]),
                         "result": trio(table[role]), "producer_source": trio(spec["producer_source"]),
                         "terminal": terminal, "streams": stream,
                         "marker_evidence": spec["marker_evidence"], "old_producer_invoked": False})
    return receipts


def bind_independent_reviews(plan, raw, docs, table):
    receipts = []
    for spec in plan["independent_reviews"]:
        checkpoint()
        role = spec["data_role"]
        result_role, original_role = role + "_peer_result", role + "_peer_original"
        need(spec["result_role"] == result_role and spec["original_role"] == original_role and
             spec["stdout_role"] == role + "_peer_stdout", "independent exact roles")
        original, report = docs[original_role], docs[result_role]
        need(original["schema"] == spec["original_schema"] and
             report["schema"] == spec["report_schema"] and
             report["status"] == spec["report_status"], "independent schema/status")
        terminal = check_terminal(get_path(original, spec["terminal_path"]), spec["terminal_chunk"])
        need(trio(get_path(original, spec["result_path"])) == trio(table[result_role]),
             "independent terminal whole result")
        need(trio(get_path(report, spec["author_report_path"])) == trio(table[role]),
             "independent exact author result")
        matches(original, spec["original_checks"])
        matches(report, spec["report_checks"])
        stream = check_streams(original, spec, raw, table, report)
        receipts.append({"data_role": role, "review_report": trio(table[result_role]),
                         "review_original": trio(table[original_role]),
                         "author_result": trio(table[role]), "terminal": terminal,
                         "streams": stream, "old_reviewer_invoked": False})
    return receipts


def load_new_module(raw):
    need(identity(raw) == MODULE_PIN, "whole new module before compilation")
    tree = ast.parse(raw.decode("ascii"), filename="fixed-new-compose-module", mode="exec")
    need(tuple(n.name for n in tree.body if isinstance(n, ast.FunctionDef)) ==
         MODULE_DEFINITIONS, "exact 24 new functions")
    imports = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    need(len(imports) == 2 and all(type(n) is ast.Import for n in imports) and
         [[a.name for a in n.names] for n in imports] == [["hashlib"], ["json"]],
         "only preloaded standard imports")
    need([n.name for n in tree.body if isinstance(n, ast.ClassDef)] == ["JoinRefusal"],
         "one fixed refusal class")
    for node in tree.body:
        need(type(node) in (ast.Import, ast.FunctionDef, ast.ClassDef, ast.Assign, ast.Expr),
             "declarations only and no runnable entry")
        if type(node) is ast.Expr:
            need(type(node.value) is ast.Constant and type(node.value.value) is str,
                 "documentation expression only")
    allowed = dict(vars(builtins))
    for name in ("open", "eval", "exec", "compile", "input", "breakpoint"):
        allowed.pop(name, None)
    def restricted_import(name, globals=None, locals=None, fromlist=(), level=0):
        need(level == 0 and name in ("hashlib", "json"), "new standard-only import")
        return {"hashlib": hashlib, "json": json}[name]
    allowed["__import__"] = restricted_import
    module = types.ModuleType("_fixed_new_f10_callee_composition")
    module.__dict__["__builtins__"] = allowed
    code = compile(tree, "fixed-new-compose-module", "exec", dont_inherit=True, optimize=0)
    exec(code, module.__dict__)
    return module


def finite_controls(module, saved, counts):
    evidence = []
    bad = dict(saved["f10"])
    entry = dict(bad["entry_relation"])
    paths = list(entry["entry_to_normal_return_paths"])
    branch = dict(paths[4])
    calls = list(branch["calls"])
    event = dict(calls[-1])
    need(event["callee"] == "f11" and event["args"][2]["k"] == "sub64",
         "fixed finite-control input")
    arguments = list(event["args"])
    arguments[2] = arguments[2]["a"][0]
    event["args"] = arguments
    calls[-1], branch["calls"] = event, calls
    paths[4] = branch
    entry["entry_to_normal_return_paths"] = paths
    bad["entry_relation"] = entry
    controls = [("f11_count_minus_one_replaced_by_count", module.check_caller,
                 (bad,), "entry-substituted ordered arguments")]
    bad_parent = dict(saved["f10"])
    memory = dict(bad_parent["complete_activation_memory"])
    memory["parent_covered_span"] = [-1808, 8]
    bad_parent["complete_activation_memory"] = memory
    controls.append(("complete_parent_incoming_return_omitted", module.check_caller,
                     (bad_parent,), "complete parent control cells"))
    bad_helper = dict(saved["helper"])
    writes = dict(bad_helper["combined_may_write_footprint"])
    writes["nested_f39_locals"] = [-2192, -1400]
    bad_helper["combined_may_write_footprint"] = writes
    controls.append(("nested_f39_private_write_cell_omitted", module.check_nested_helper,
                     (saved["f12_pre"], bad_helper), "complete adopted helper write footprint"))
    for label, function, args, expected in controls:
        checkpoint()
        counts["finite_predicate_controls"] += 1
        need(counts["finite_predicate_controls"] <= 3, "three new finite predicate calls")
        try:
            function(*args)
        except module.JoinRefusal as error:
            need(str(error) == expected, "finite exact refusal label")
            evidence.append({"control": label, "predicate": function.__name__,
                             "expected_refusal": expected, "rejected": True})
        else:
            raise Refusal("finite metadata mutation accepted")
    return evidence


def check_composition_result(value, saved):
    need(value["schema"] == "heptakernel.f10-full-callee-saved-composition.v1" and
         value["status"] == "SAVED_CONDITIONAL_F10_CALLEE_COMPOSITION_JOIN_PASS",
         "new composition schema/status")
    need(value["caller_paths"] == 7 and value["unreduced_conjunctions"] == 26 and
         len(value["cases"]) == 26 and
         [sum(x["caller_route_number"] == i for x in value["cases"]) for i in range(7)] ==
         [1, 1, 9, 1, 4, 1, 9], "26 unreduced complete route combinations")
    need(value["retained_original_caller_premises_as_historical_evidence"] ==
         saved["f10"]["preconditions"], "all original 13 sentences retained")
    need(value["active_caller_environmental_premises"] ==
         [{"original_index": i, "text": text} for i, text in
          enumerate(saved["f10"]["preconditions"]) if i not in (8, 11, 12)],
         "behavior/reference/conclusion excluded from antecedents")
    need(value["discharged_behavioral_premise_used_as_antecedent"] is False and
         value["indirect_original_scope_premise_used_as_antecedent"] is False and
         value["original_caller_return_conclusion_used_as_antecedent"] is False,
         "noncircular conditional classification")
    need(value["callee_preconditions"] == {
        "f11": saved["f11_pre"]["preconditions"], "f12": saved["f12_pre"]["preconditions"],
        "f38_f39": saved["helper"]["preconditions"]}, "all complete callee premises")
    need(value["all_conjunctions_asserted_feasible"] is False and
         value["whole_system_gates_closed"] == 0 and
         all(v is False for v in value["conditionality"].values()), "qualification boundary")
    return {"caller_paths": 7, "unreduced_conjunctions": 26,
            "normal_result_set_under_all_premises": value["normal_result_set_under_all_stated_premises"],
            "historical_caller_sentences": 13,
            "active_original_indices": [i for i in range(13) if i not in (8, 11, 12)],
            "callee_premise_counts": {k: len(v) for k, v in value["callee_preconditions"].items()},
            "all_conjunctions_feasible_claimed": False}


def install_limits():
    need(sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 12)
         and sys.platform == "linux" and sys.flags.isolated == 1 and
         sys.flags.no_site == 1 and sys.dont_write_bytecode and
         sys.flags.optimize == 0 and __debug__, "isolated CPython entry")
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CPU, (50, 50))
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024 * 1024, 16 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.setitimer(signal.ITIMER_REAL, max(0.001, HARD_END - time.monotonic()))
    # Absolute hard timer remains installed through interpreter exit.


def observe(plan_sha, self_sha):
    before, after, raw, parsed, specifications = {}, {}, {}, {}, {}
    counts = {"new_module_loads": 0, "compose_saved_relations": 0,
              "finite_predicate_controls": 0, "old_producers": 0, "old_decoders": 0,
              "old_reviewers": 0, "targets": 0, "compilers": 0, "guest": 0, "refs_written": 0}
    error_record, result_receipt = None, None
    provenance, peer_bindings, controls, summary = [], [], [], {}
    start_written, result_write_started, out_owned = False, False, False
    own_path = Path(__file__).absolute()
    try:
        private_dir(ROOT)
        private_dir(INPUTS)
        need(not OUT.exists() and not OUT.is_symlink(), "new exclusive output directory")
        OUT.mkdir(mode=0o700)
        out_owned = True
        own_raw, own_read = read_whole(own_path, cap=256 * 1024)
        need(own_read["sha256"] == self_sha, "frozen complete observer SHA256")
        before["observer"] = own_read
        specifications["observer"] = (own_path, trio(own_read), 0o600, 256 * 1024)
        plan_raw, plan_read = read_whole(PLAN_PATH, cap=512 * 1024)
        need(plan_read["sha256"] == plan_sha, "frozen complete plan SHA256")
        before["input_plan"] = plan_read
        specifications["input_plan"] = (PLAN_PATH, trio(plan_read), 0o600, 512 * 1024)
        plan = parse_json(plan_raw)
        table = validate_plan(plan)
        need(set(os.listdir(INPUTS)) == {v["filename"] for v in table.values()},
             "exact fixed input directory")
        write_new("begin.json", {
            "schema": "heptakernel.f10-callee-observer-begin.v1",
            "status": "NEW_INVOCATION_STARTED_NOT_A_RESULT",
            "observer": trio(own_read), "input_plan": trio(plan_read), "new_module": MODULE_PIN,
            "expected_saved_files": len(table), "complete_composition_call_budget": 1,
            "finite_predicate_control_budget": 3, "hard_total_seconds": 60,
            "work_checkpoint_seconds": 45, "calls_at_begin": counts})
        start_written = True
        for role, entry in table.items():
            specifications[role] = (INPUTS / entry["filename"], trio(entry), 0o600, MAX_FILE)
        for host in plan["host_files"]:
            specifications["host_" + host["role"]] = (
                Path(host["path"]), trio(host), host["mode"], MAX_HOST)
        for role, spec in list(specifications.items()):
            if role in ("observer", "input_plan"):
                continue
            content, receipt = read_whole(spec[0], spec[1], mode=spec[2], cap=spec[3])
            before[role] = receipt
            if not role.startswith("host_"):
                raw[role] = content
        for role, entry in table.items():
            if entry["format"] == "json":
                parsed[role] = parse_json(raw[role], metadata=role not in RELATIONS)
        need(parsed["module_source_peer"]["source"] == MODULE_PIN and
             parsed["module_source_peer"]["source_findings_remaining"] == [],
             "complete independent current module review")
        need(parsed["module_revision"]["after"] == MODULE_PIN and
             parsed["module_revision"]["old_module_calls"] == 1 and
             parsed["module_revision"]["new_module_calls"] == 0,
             "preserved failed prior call and uninvoked new revision")
        provenance = bind_producers(plan, raw, parsed, table)
        peer_bindings = bind_independent_reviews(plan, raw, parsed, table)
        saved = {role: parsed[role] for role in RELATIONS}
        checkpoint()
        counts["new_module_loads"] += 1
        module = load_new_module(raw["module"])
        controls = finite_controls(module, saved, counts)
        checkpoint()
        counts["compose_saved_relations"] += 1
        need(counts["compose_saved_relations"] == 1, "one full composition invocation")
        result = module.compose_saved_relations(saved, raw["object"], raw["source"])
        checkpoint()
        summary = check_composition_result(result, saved)
        result_write_started = True
        result_receipt = write_new("composition-result.json", result)
    except BaseException as error:
        text = "".join(traceback.format_exception(type(error), error, error.__traceback__))
        encoded = text.encode("utf-8")
        error_record = {"type": type(error).__name__, "message": str(error),
                        "complete_trace": text if len(encoded) <= 256 * 1024 else None,
                        "trace_identity": identity(encoded),
                        "trace_prefix_if_over_cap": text[:8192] if len(encoded) > 256 * 1024 else None,
                        "composition_output_write_started": result_write_started,
                        "composition_result_complete_readback": result_receipt is not None,
                        "calls_at_first_failure": dict(counts)}
        try:
            print(text, file=sys.stderr, end="", flush=True)
        except BaseException:
            pass
    finally:
        for role, spec in specifications.items():
            try:
                content, receipt = read_whole(spec[0], spec[1], mode=spec[2],
                                              cap=spec[3], retaining=True)
                after[role] = {"whole": receipt, "equal_to_before":
                               role in before and trio(receipt) == trio(before[role]) and
                               receipt["stat"] == before[role]["stat"]}
            except BaseException as error:
                after[role] = {"equal_to_before": False, "type": type(error).__name__,
                               "message": str(error)}
        all_equal = (len(specifications) == 51 and len(before) == 51 and len(after) == 51
                     and all(x["equal_to_before"] is True for x in after.values()))
        if not all_equal and error_record is None:
            error_record = {"type": "AfterreadRefusal",
                            "message": "45 inputs plus plan/observer/four hosts did not remain equal",
                            "calls_at_first_failure": dict(counts)}
        report = {"schema": "heptakernel.f10-callee-composition-observer.v1",
                  "status": "ONE_NEW_SAVED_COMPOSITION_OBSERVATION_PASS" if error_record is None else
                            "NEW_SAVED_COMPOSITION_OBSERVATION_FAILED",
                  "new_module": MODULE_PIN, "original_producer_bindings": provenance,
                  "independent_actual_review_bindings": peer_bindings,
                  "complete_input_before": before, "complete_input_after": after,
                  "all_51_whole_afterreads_equal": all_equal, "calls": counts,
                  "local_negative_controls": controls,
                  "composition_result": trio(result_receipt) if result_receipt else None,
                  "composition_summary": summary, "first_failure": error_record,
                  "elapsed_ns": time.monotonic_ns() - START_NS,
                  "conditionality": {"physical_mapping_or_aliasing_proved": False,
                                    "hardware_atomic_or_fence_semantics_observed": False,
                                    "SMP_IRQ_or_whole_kernel_qualified": False},
                  "requires_unique_outer_exit_zero_complete_streams_no_failure_and_all_afterreads": True,
                  "hard_stop_can_leave_incomplete_receipts": True}
        try:
            if out_owned:
                if error_record is not None:
                    write_new("first-failure.json", {
                        "schema": "heptakernel.f10-callee-observer-first-failure.v1",
                        "status": "FAILURE_ANY_SUCCESS_APPEARANCE_INVALID",
                        "first_failure": error_record, "begin_written": start_written,
                        "all_afterreads_equal": all_equal, "calls": counts}, retaining=True)
                report_receipt = write_new("observer-report.json", report, retaining=True)
                if error_record is None:
                    print(json.dumps({
                        "schema": "heptakernel.f10-callee-observer-terminal.v1",
                        "status": report["status"], "report": trio(report_receipt),
                        "composition_result": trio(result_receipt), "caller_paths": 7,
                        "unreduced_conjunctions": 26, "module_calls": 1,
                        "local_predicate_controls": 3, "whole_afterreads": 51,
                        "complete_postreads_equal": True,
                        "old_producer_decoder_or_target_calls": 0,
                        "unconditional_kernel_qualification": False},
                        sort_keys=True, allow_nan=False), flush=True)
        except BaseException as error:
            if error_record is None:
                error_record = {"type": type(error).__name__, "message": str(error),
                                "phase": "final_report_or_stdout"}
                try:
                    write_new("first-failure.json", {
                        "schema": "heptakernel.f10-callee-observer-first-failure.v1",
                        "status": "FAILURE_ANY_SUCCESS_APPEARANCE_INVALID",
                        "first_failure": error_record, "calls": counts}, retaining=True)
                except BaseException:
                    pass
            try:
                print("OBSERVER_RETENTION_FAILURE: " + str(error), file=sys.stderr, flush=True)
            except BaseException:
                pass
    return 0 if error_record is None else 1


def main():
    install_limits()
    need(len(sys.argv) == 5 and sys.argv[1] == "--plan-sha256" and
         sys.argv[3] == "--self-sha256", "exact frozen arguments")
    for value in (sys.argv[2], sys.argv[4]):
        need(len(value) == 64 and all(c in "0123456789abcdef" for c in value),
             "whole SHA256 argument")
    return observe(sys.argv[2], sys.argv[4])


if __name__ == "__main__":
    raise SystemExit(main())

