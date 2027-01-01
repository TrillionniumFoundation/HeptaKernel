#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay the original shared-configuration journals without subject execution."""
from __future__ import annotations

import argparse
import ctypes  # Initialize Python's own API before refusing later native loads.
import gzip
import json
from pathlib import Path
import shutil
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Saved replay requires assertions")
sys.dont_write_bytecode = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", type=Path, required=True)
    parser.add_argument("--execution-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = args.checkout.resolve(strict=True)
    report_path = args.execution_report.resolve(strict=True)
    output = args.output.resolve()
    if output.exists():
        raise SystemExit("Replay output must be fresh")
    decoder = Path(shutil.which("objdump") or "").resolve(strict=True)
    executions = []

    def audit(event, values):
        if event in ("ctypes.dlopen", "ctypes.dlsym", "ctypes.dlsym/handle",
                     "os.system", "os.fork", "os.forkpty", "os.exec",
                     ):
            raise AssertionError(("Replay execution refused", event))
        if event in ("subprocess.Popen", "os.posix_spawn"):
            executable, argv = values[:2]
            assert Path(executable).resolve(strict=True) == decoder
            assert Path(argv[0]).resolve(strict=True) == decoder
            if event == "subprocess.Popen":
                executions.append(dict(executable=str(decoder), argv=list(argv)))
            else:
                assert executions and executions[-1]["argv"] == list(argv)

    sys.addaudithook(audit)
    sys.path[:0] = [str(root / "tests"), str(root / "tools")]
    import test_disk_init_shared_config_v2_native as host
    assert Path(host.__file__).resolve() == root / "tests/test_disk_init_shared_config_v2_native.py"
    build = host.build
    before = build.identity(report_path)
    result = json.loads(report_path.read_bytes())
    assert result["schema"] == host.SCHEMA and result["status"] == "PASS"
    assert result["static_bindings_verified_before_and_after"] is True
    assert result["ordinary_configuration_exports_only"] is True
    assert result["default_runtime_adopted"] is False
    assert result["boot_coupling"] is False
    for field in ("guest_executions", "physical_backend_calls", "privileged_provider_calls",
                  "loader_calls", "policy_bootstrap_calls"):
        assert type(result[field]) is int and result[field] == 0
    build_report = result["build_report"]
    assert build.identity(build_report["path"]) == build_report
    compiled = json.loads(Path(build_report["path"]).read_bytes())
    build.verify(compiled)
    assert compiled["source_inputs"] == result["source_inputs"]
    assert compiled["compilers"] == result["compiler_bindings"]
    assert {name: row["library"] for name, row in compiled["modules"].items()} == result["compiled_modules"]

    journals = Path(result["output"]) / "journals"
    ledger = host.reconcile_journals(journals)
    counts = host.require_complete_accounting(ledger)
    assert ledger == result["journal_accounting"]
    assert result["native_target_calls"] == result["recorded_return_rows"] == 251
    assert result["correct_native_calls"] == 246 and result["incorrect_native_calls"] == 5
    assert len(result["incorrect_controls"]) == 5
    assert {row["variant"] for row in result["incorrect_controls"]} == set(build.EDITS)
    assert all(row["detected"] and row["native_calls"] == 1 for row in result["incorrect_controls"])

    compressed = result["gzip_trace_artifacts"] + result["protected_child_artifacts"]
    assert len(result["gzip_trace_artifacts"]) == 5 and len(result["protected_child_artifacts"]) == 56
    for row in compressed:
        assert build.identity(row["path"]) == row
        with gzip.open(row["path"], "rb") as stream:
            for line in stream:
                json.loads(line)
    assert build.identity(report_path) == before
    assert build.identity(build_report["path"]) == build_report
    summary = dict(schema="heptakernel.disk-init-shared-config-saved-replay.v2",
        status="PASS", original_execution_report=before, original_build_report=build_report,
        source_inputs=len(compiled["source_inputs"]), native_graphs=len(compiled["modules"]),
        checked_journals=len(ledger["artifacts"]), checked_compressed_artifacts=len(compressed),
        replayed_known_returns=ledger["known_returns"], replayed_complete_observations=ledger["completed_observations"],
        sections=counts, maximum_required_stack=max(row["stack"]["maximum_required_bytes"]
            for row in compiled["modules"].values()), unchanged_stack_capacity=65536,
        permitted_static_decoder_invocations=executions, native_subject_library_loads=0,
        new_subject_native_calls=0, new_hia_compiler_invocations=0, new_guest_executions=0,
        default_runtime_adopted=False, full_linux_acceptance="HOLD")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: value for key, value in summary.items()
                      if key != "permitted_static_decoder_invocations"}, sort_keys=True))


if __name__ == "__main__":
    main()
