#!/usr/bin/env python3
"""Execute the verified ordinary openat entry, or replay saved observations."""
from __future__ import annotations

import argparse
import json
import sys
import time
import traceback
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_typed_openat_v1_host_support as host


def run(args):
    input_path = Path(args.verify_only or args.graph_report).resolve() if not args.source_only else None
    protected = [] if input_path is None else [input_path.parent]
    if args.verify_only:
        protected.append(Path(host.read_json(input_path)["graph_report"]["path"]).parent)
    output = host.fresh_output(args.output, *protected)
    report = dict(schema=host.SCHEMA, status="RUNNING", output=str(output),
                  mode="saved" if args.verify_only else "source-only" if args.source_only else "native",
                  calls=dict(attempted=0, returned=0, entries={}), calls_finalized=False,
                  library_load_attempts=0, new_library_loads=0, admitted_library_loads=0,
                  new_hia_compiles=0, new_gate_calls=0, privileged_calls=0,
                  guest_executions=0, default_runtime_adopted=False, full_linux_acceptance="HOLD",
                  qualification=host.qualification(), python=sys.version,
                  argv=sys.argv, started_unix_ns=time.time_ns())
    audit = host.ExecutionAudit()
    try:
        with audit:
            report["private_temporary_directory"] = host.private_temporary_directory()
            if args.verify_only:
                original_identity = host.identity(input_path)
                original = json.loads(host.checked(original_identity))
                host.verify_original_report(original)
                host.verify_artifacts(original)
                host.checked(original["graph_report"])
                graph, graph_identity = host.verify_graph(original["graph_report"]["path"], audit)
                assert graph_identity == original["graph_report"]
                host.verify_sources(original["source_inputs"], Path(original["output"]))
                report["source_inputs"] = host.snapshot_sources(output)
                assert report["source_inputs"] == original["source_inputs"]
                report["model"] = host.model_summary()
                assert report["model"] == original["model"]
                host.verify_loaded_binding(graph, Path(original["output"]))
                report["replay"] = host.replay_observations(original)
                report.update(original_report=original_identity, graph_report=graph_identity)
                host.verify_graph(graph_identity["path"], audit)
                host.checked(original_identity)
                host.verify_artifacts(original)
                assert not audit.loads and len(audit.processes) == 2
            elif args.graph_report:
                graph, graph_identity = host.verify_graph(input_path, audit)
                report.update(graph_report=graph_identity, source_inputs=host.snapshot_sources(output),
                              model=host.model_summary())
                host.verify_sources(report["source_inputs"], output)
                host.checked(graph_identity)
                host.save(output / "report.json", report)
                with host.frozen_library(graph, output, report, audit) as function:
                    host.run_calls(function, output, report)
                report["replay"] = host.replay_observations(report)
                host.verify_loaded_binding(graph, output)
                host.verify_graph(input_path, audit)
                host.checked(graph_identity)
                assert len(audit.loads) == 1 and len(audit.processes) == 2
                assert (report["library_load_attempts"], report["new_library_loads"],
                        report["admitted_library_loads"]) == (1, 1, 1)
            else:
                report.update(source_inputs=host.snapshot_sources(output), model=host.model_summary())
                assert not audit.loads and not audit.processes
            host.verify_sources(report["source_inputs"], output)
            missing = sorted(audit.project_reads - set(report["source_inputs"]))
            assert not missing, missing
            report.update(status="PASS", calls_finalized=True)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        raise
    finally:
        report.update(finished_unix_ns=time.time_ns(), source_audit=audit.receipt())
        returned, attempted = report["calls"]["returned"], report["calls"]["attempted"]
        report["new_native_calls"] = returned if returned == attempted else None
        report["native_call_count_bounds"] = [returned, attempted]
        report["output_files"] = host.artifact_inventory(output)
        host.save(output / "report.json", report)
        print(json.dumps({key: report.get(key) for key in (
            "status", "mode", "calls", "library_load_attempts", "new_library_loads",
            "admitted_library_loads", "new_native_calls", "new_hia_compiles", "new_gate_calls",
            "privileged_calls", "guest_executions", "error")}, sort_keys=True))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--graph-report")
    mode.add_argument("--verify-only", metavar="ORIGINAL_REPORT")
    mode.add_argument("--source-only", action="store_true")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    run(args)


if __name__ == "__main__":
    main()
