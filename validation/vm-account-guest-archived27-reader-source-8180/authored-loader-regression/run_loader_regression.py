#!/usr/bin/env python3
"""Authored syntax/loading/metadata-only regression. No archived27 invocation."""
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time

ROOT = Path(__file__).resolve().parent
CHECKOUT, TASK, SETUP = (ROOT / name for name in ("checkout", "task", "setup"))
SOURCE = CHECKOUT / "tools/review_vm_account_guest_archived27_saved.py.in"
EXPECTED = {"bytes": 37408, "sha256": "a82028e02cc1cc2618ad68f1dd3dc13cf0933e428cebc1f64ce7e4f79a20f8ec",
            "git_blob": "e22f76189163efecba434fcdb18d3d09175898ea"}
CASES, FORBIDDEN = [], []
started = time.monotonic()
def ident(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}
def require(ok, message):
    if not ok:
        raise AssertionError(message)
def audit(event, args):
    if event in {"subprocess.Popen", "os.system", "os.posix_spawn", "os.exec", "socket.connect"}:
        FORBIDDEN.append({"event": event})
        raise AssertionError("No target process or network is permitted")
sys.addaudithook(audit)
BLOCKED_FUNCTIONS = {"verify_campaign", "review_prefix", "install_streaming_files",
                     "archive_prefix", "materialize_prefix", "release_prefix"}
def profile(frame, event, arg):
    if event == "call" and frame.f_code.co_name in BLOCKED_FUNCTIONS:
        FORBIDDEN.append({"function": frame.f_code.co_name, "source": frame.f_code.co_filename})
        raise AssertionError("No original campaign, transport mutation or adapter is permitted")
sys.setprofile(profile)
def case(name, action, *, rejected=False, message=None):
    record = {"name": name, "expected": "rejection" if rejected else "acceptance"}
    try:
        value = action()
        if rejected:
            record.update(passed=False, failure="expected rejection was not observed")
        else:
            require(value is not False, "positive condition")
            record.update(passed=True)
    except Exception as error:
        record.update(error_type=type(error).__name__, error=str(error))
        record["passed"] = bool(rejected and (message is None or message in str(error)))
    CASES.append(record)

raw = SOURCE.read_bytes()
require(ident(raw) == EXPECTED, "candidate whole bytes before loading")
tree = ast.parse(raw, filename=str(SOURCE))
case("complete_python_source_parses", lambda: isinstance(tree, ast.Module))
namespace = {"__name__": "_authored_archived27_loader_regression", "__file__": str(SOURCE), "__package__": None}
exec(compile(raw, str(SOURCE), "exec", dont_inherit=True), namespace)
case("source_import_keeps_actual_gate_None", lambda: namespace["ACTUAL_BINDING"] is None)
loaded = namespace["load_fixed_sources"](CHECKOUT)
case("whole_original_reader_and_transport_load_without_main",
     lambda: loaded["reader"]["ACTUAL_BINDING"] is None and loaded["transport"]["ACTUAL_BINDING"] is None)
case("unchanged_original_functions_share_original_module_globals",
     lambda: loaded["reader"]["verify_campaign"].__globals__ is loaded["reader"]
     and loaded["reader"]["review_prefix"].__globals__ is loaded["reader"])
case("unchanged_original_limits",
     lambda: loaded["reader"]["MAX_PREFIX_FILES"] == loaded["transport"]["MAX_FILES"] == 96
     and loaded["reader"]["MAX_FILE"] == loaded["transport"]["MAX_FILE_BYTES"] == 64 * 1024 * 1024
     and loaded["reader"]["MAX_PREFIX_INPUT"] == loaded["transport"]["MAX_ALL_BYTES"] == 128 * 1024 * 1024)
case("None_gate_rejects_before_any_path_or_output_access",
     lambda: namespace["review_archived_campaign"](None, None, None, None),
     rejected=True, message="actual original27 descriptor/index/common qualifications are None")
base = {"path": "prefixes/00/saved.bin", "mode": 0o500, **ident(b"authored inert bytes"),
        "original_path": "/recorded-original-location/saved.bin"}
projection = namespace["role_projection"]({"saved": base}, "authored")
case("role_projection_preserves_metadata_and_exact_byte_mode_fields",
     lambda: projection == {base["path"]: {key: base[key] for key in ("mode", "bytes", "sha256", "git_blob")}})
case("original_path_not_removed_or_rewritten", lambda: base["original_path"] == "/recorded-original-location/saved.bin")
case("duplicate_physical_role_path", lambda: namespace["role_projection"]({"a": base, "b": base}, "authored"),
     rejected=True, message="unique physical path")
for label, change in (
    ("absolute_path", {"path": "/outside/file"}), ("parent_path", {"path": "../file"}),
    ("boolean_size", {"bytes": True}), ("oversize_file", {"bytes": 64 * 1024 * 1024 + 1}),
    ("bad_digest", {"sha256": "g" * 64}), ("special_file_mode", {"mode": 0o4755}),
):
    case(label, lambda change=change: namespace["role_projection"]({"a": {**base, **change}}, "authored"),
         rejected=True)
badpin = {**namespace["FIXED_SOURCES"]["reader"], "sha256": "0" * 64}
case("wrong_complete_original_source_digest", lambda: namespace["pin_file"](CHECKOUT, badpin),
     rejected=True, message="whole fixed source")
roots = {"task": str(TASK), "checkout": str(CHECKOUT), "setup": str(SETUP)}
all_inputs = [str(SOURCE), *(item["path"] for item in loaded["items"].values())]
before = namespace["workflow_charge"](roots, all_inputs, 17, full_readback=True)
case("whole_three_root_inventory_and_exact_pending_arithmetic",
     lambda: before["pending_output_bytes"] == 17
     and before["physical_files"] == len(before["inventory"])
     and before["physical_bytes"] == sum(row["bytes"] for row in before["inventory"].values())
     and before["total_with_pending"] == before["physical_bytes"] + 17
     and all(path in before["inventory"] for path in all_inputs))
case("missing_setup_root", lambda: namespace["workflow_charge"]({k: v for k, v in roots.items() if k != "setup"}),
     rejected=True, message="all three complete physical roots")
case("boolean_pending_bytes", lambda: namespace["workflow_charge"](roots, pending_bytes=True),
     rejected=True, message="explicit nonnegative")
case("unchanged_128MiB_aggregate_gate_without_large_allocation",
     lambda: namespace["workflow_charge"](roots, pending_bytes=128 * 1024 * 1024),
     rejected=True, message="128 MiB includes")
outside = {**roots, "checkout": str(ROOT / "empty-checkout")}
case("own_source_outside_three_roots_is_rejected", lambda: namespace["workflow_charge"](outside),
     rejected=True, message="self, every original")
link = TASK / "authored-symbolic-file"
os.symlink(TASK / "authored.bin", link)
try:
    case("symbolic_task_file_is_rejected", lambda: namespace["workflow_charge"](roots),
         rejected=True, message="no symbolic workflow path")
finally:
    link.unlink()
case("original_source_bytes_unchanged_after_loading", lambda: SOURCE.read_bytes() == raw
     and all(ident(Path(item["path"]).read_bytes()) == {
         key: namespace["FIXED_SOURCES"][role][key] for key in ("bytes", "sha256", "git_blob")}
             for role, item in loaded["items"].items()))
case("no_forbidden_process_network_or_original_algorithm_invocation", lambda: not FORBIDDEN)
sys.setprofile(None)
final_budget = namespace["workflow_charge"](roots, all_inputs, full_readback=True)
report = {
    "schema": "heptakernel.vm-account-guest-archived27-authored-loader-regression.v1",
    "status": "AUTHORED_SOURCE_LOADING_AND_METADATA_CHECKS_PASS" if all(row["passed"] for row in CASES)
              else "AUTHORED_SOURCE_LOADING_AND_METADATA_CHECKS_FAIL",
    "candidate": EXPECTED, "method": ident(Path(__file__).read_bytes()),
    "python": {"executable": sys.executable, "version": sys.version, "optimize": sys.flags.optimize,
               "isolated": sys.flags.isolated, "no_site": sys.flags.no_site, "dont_write_bytecode": sys.dont_write_bytecode},
    "cases": CASES, "cases_total": len(CASES), "cases_passed": sum(row["passed"] for row in CASES),
    "source_loading": loaded["receipt"], "synthetic_three_root_budget": final_budget,
    "original_campaign_invocations": 0, "original_prefix_reviews": 0,
    "transport_archive_materialize_release_invocations": 0, "temporary_Files_substitutions": 0,
    "actual_guest_executions": 0, "actual_HIA_executions": 0, "forbidden_actions": FORBIDDEN,
    "actual_capture_or_workflow_budget_qualification": None,
    "scope": "Only complete fixed source loading, syntax, admission refusal and authored metadata/budget controls.",
    "elapsed_seconds": time.monotonic() - started,
}
output = ROOT / "regression-report.json"
with output.open("xb") as stream:
    stream.write((json.dumps(report, sort_keys=True, indent=2) + "\n").encode())
    stream.flush()
    os.fsync(stream.fileno())
print(json.dumps({"status": report["status"], "cases": len(CASES), "passed": report["cases_passed"],
                  "original_campaign_invocations": 0, "guest_executions": 0}, sort_keys=True))
raise SystemExit(0 if all(row["passed"] for row in CASES) else 1)
