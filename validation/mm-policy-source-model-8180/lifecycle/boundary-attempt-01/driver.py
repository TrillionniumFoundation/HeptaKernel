#!/usr/bin/env python3
"""Six bounded source-model refusals at the live-child identity boundary.

This additive receipt does not change the frozen 2,526-case campaign. It reads
HIA as text through the fixed parser/interpreter; no native object is opened.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
import types

DRIVER_PIN = {"bytes": 32112, "sha256": "aa1712adc0168e8c8573e42214e17a8035978de9bab2eba9b5c79359071467a3",
              "git_blob": "4c84a8ec418b81670121e5e5f0a2b4bb86a24917"}


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def run(source_root, analysis_root, output):
    require(not output.exists(), "fresh output directory required")
    own_path = Path(__file__).resolve()
    own_raw = own_path.read_bytes()
    driver_path = analysis_root / "check_task_mm_policy_lifetime_source.py"
    driver_raw = driver_path.read_bytes()
    require(identity(driver_raw) == DRIVER_PIN, "frozen lifecycle driver differs")
    module = types.ModuleType("_fixed_lifecycle_driver_4c84a8ec")
    module.__file__ = str(driver_path)
    sys.modules[module.__name__] = module
    exec(compile(driver_raw, str(driver_path), "exec"), module.__dict__)
    model_path = analysis_root / "check_mm_policy_source_model.py"
    oracle_path = analysis_root / "check_mm_policy_source_cases.py"
    model, model_raw = module.load_analysis(model_path, module.MODEL_PIN, "_boundary_model_17640f77")
    oracle, oracle_raw = module.load_analysis(oracle_path, module.ORACLE_PIN, "_boundary_oracle_595e7d86")
    inputs = {name: (source_root / name).read_bytes() for name in module.SOURCE_PINS}
    for name, raw in inputs.items():
        require(identity(raw) == module.SOURCE_PINS[name], "lifecycle source identity differs: " + name)
    program = model.parse_program(inputs["src/task_mm_policy_lifetime.hepta"])
    require(program.exports == tuple(module.EXPORTS.values()), "export order differs")
    payload = module.baseline_payload(oracle)
    campaign = module.Campaign(model, oracle, program)
    fixtures = []
    for label, parent, child in (("zero-parent-child-one", 0, 1), ("parent-and-child-one", 1, 1)):
        ledger = module.live_ledger(parent=parent, child=child)
        proposed = ledger + payload
        record = module.record_bytes(proposed)
        require(not module.ledger_is_live(ledger), "invalid live-child fixture unexpectedly admitted by oracle")
        for operation, roots, before, expected in (
                ("init", (proposed,), bytes(352), 2),
                ("replace", (proposed, record), record, 4),
                ("invalidate", (record,), record, 4)):
            status, after = campaign.call(label + "-" + operation, operation, roots, before,
                                          group="live-child-identity-boundary")
            require(status == expected and after == before, "boundary refusal or complete preservation differs")
            row = campaign.rows[-1]
            require(row["source_model"]["buffer_byte_writes"] == 0, "boundary refusal made a store")
            fixtures.append({"case": row["case"], "parent_pid": parent, "child_pid": child,
                             "readonly_inputs_hex": [raw.hex() for raw in roots], "current_before_hex": before.hex(),
                             "current_expected_hex": before.hex(), "receipt": row})
    require(len(fixtures) == 6 and [row["observed_status"] for row in campaign.rows] == [2, 4, 4, 2, 4, 4],
            "six exact boundary cases required")
    raw_cases = module.json_bytes(fixtures)
    output.mkdir(parents=True)
    model.write_checked(output / "cases.json", raw_cases)
    for name, raw in inputs.items():
        require((source_root / name).read_bytes() == raw, "source changed during boundary run")
    for path, raw in ((own_path, own_raw), (driver_path, driver_raw), (model_path, model_raw), (oracle_path, oracle_raw)):
        require(path.read_bytes() == raw, "analysis bytes changed during boundary run")
    require((output / "cases.json").read_bytes() == raw_cases, "case output reread differs")
    report = {
        "schema": "heptakernel.mm-policy-lifetime-live-child-boundary-source-model.v1",
        "status": "SOURCE_MODEL_CHECKS_PASS", "component_export_source_model_calls": 6,
        "entry_statuses": {"init": {"2": 2}, "replace": {"4": 2}, "invalidate": {"4": 2}},
        "source_root": str(source_root), "source_inputs": {name: identity(raw) for name, raw in inputs.items()},
        "analysis_inputs": {str(path): identity(raw) for path, raw in
                            ((own_path, own_raw), (driver_path, driver_raw), (model_path, model_raw), (oracle_path, oracle_raw))},
        "cases": identity(raw_cases), "all_current_bytes_preserved": True, "all_refusal_store_counts_zero": True,
        "complete_current_bytes_compared": sum(row["complete_current_bytes_compared"] for row in campaign.rows),
        "readonly_bytes_compared": sum(row["readonly_bytes_compared"] for row in campaign.rows),
        "guard_bytes_compared": sum(row["guards_compared_bytes"] for row in campaign.rows),
        "largest_case_steps": max(row["source_model"]["steps"] for row in campaign.rows),
        "largest_case_depth": max(row["source_model"]["maximum_call_depth"] for row in campaign.rows),
        "analysis_loading": "Three fixed Python files executed from the same bytes whose complete identities were checked; no pyc lookup.",
        "hia_handling": "Explicit bounded source parsing and interpretation; no HIA text is Python code.",
        "all_inputs_and_outputs_reread": True,
        "executions": {"python_analysis_module_loads_from_verified_bytes": 3, "native_subject_entries": 0,
                       "native_compilers": 0, "linkers": 0, "native_prelink_entries": 0,
                       "native_libraries_loaded": 0, "guest_runs": 0, "privileged_operations": 0},
        "limits": ["Canonical live-child metadata requires positive parent PID and a distinct positive child PID.",
                   "Numeric parent 0 / child 1 is refused; no invented positive parent makes a default init task qualify.",
                   "This source model neither observes current task identity nor establishes MM ownership or authority.",
                   "No source, core, driver or earlier report was altered; these six calls are an additive bounded receipt."]}
    model.write_checked(output / "report.json", module.json_bytes(report))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--analysis-root", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated == 1, "run Python with -I")
    report = run(args.source_root.resolve(), args.analysis_root.resolve(), args.output.resolve())
    print(json.dumps({key: report[key] for key in ("status", "component_export_source_model_calls", "entry_statuses", "executions")}, sort_keys=True))


if __name__ == "__main__":
    main()
