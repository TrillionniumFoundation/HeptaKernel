#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the actual HIA adapter, retain complete mappings, and replay the fixed catalog."""
from __future__ import annotations
import argparse
from contextlib import ExitStack
import gzip
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import pmm_multi_arena_linux_bitmap_adapter_v1_cases as cases
import pmm_multi_arena_linux_bitmap_adapter_v1_native_support as native
from hia_link_views_support import GuardedView

require, same, sha = native.require, native.same, native.sha
canonical, read_json, identity, save = native.canonical, native.read_json, native.identity, native.save
SCRIPT = Path(__file__).resolve()
SCHEMA = "heptakernel.pmm-multi-arena-linux-bitmap-adapter-native.v1"
ROW_SCHEMA = "heptakernel.pmm-multi-arena-linux-bitmap-adapter-call.v1"
RUN_FILES = {"observations/trace.jsonl.gz", "observations/journal.jsonl", "observations/report.json",
             "worker.stdout", "worker.stderr", "worker-command.json"}
REPORT_KEYS = {"schema", "status", "output", "build", "worker", "artifacts", "catalog", "counters",
               "saved_replay", "guest_executions", "default_runtime_changed", "full_linux_acceptance"}


def fixed_metadata(row):
    return dict(schema=ROW_SCHEMA, index=row["index"], name=row["name"], suite=row["suite"],
        chain=row["chain"], chain_ordinal=row["chain_ordinal"], previous_call=row["previous_call"],
        native_call_returned=True)


def expected_record(row):
    roots = []
    for i, (before, after) in enumerate(zip(row["before"], row["after"])):
        offset, initial = cases.mapping(before, cases.SALTS[i])
        after_offset, observed = cases.mapping(after, cases.SALTS[i])
        require(offset == after_offset, "Model root length changed")
        roots.append(dict(role=cases.ROLES[i], logical_bytes=len(before), mapped_bytes=len(initial),
            offset=offset, readonly=i == 0, exact_end_guard_page=True,
            before_hex=initial.hex(), after_hex=observed.hex()))
    return dict(**fixed_metadata(row), status=row["status"], roots=roots)


def enter_record(row):
    return dict(event="enter", index=row["index"], name=row["name"], previous_call=row["previous_call"],
                input_sha256=[sha(raw) for raw in row["before"]])


def return_record(record):
    return dict(event="return", index=record["index"], status=record["status"], record_sha256=sha(canonical(record)))


def counters(rows):
    catalog = cases.catalog_identity(rows)
    return dict(actual_subject_calls=len(rows), complete_root_observations=3 * len(rows),
                readonly_request_calls=len(rows), exact_end_guarded_roots=3 * len(rows),
                journal_entries=2 * len(rows), lifecycle_chains=catalog["lifecycle_chains"],
                logical_bytes=sum(len(raw) for row in rows for raw in row["before"]),
                complete_mapping_bytes=sum(len(cases.mapping(raw, cases.SALTS[i])[1])
                    for row in rows for i, raw in enumerate(row["before"])),
                statuses=catalog["statuses"], suites=catalog["suites"])


def replay_records(records, journal, rows=None):
    """Rebuild every expected row; manifest hashes cannot replace these comparisons."""
    rows = cases.catalog() if rows is None else rows
    records, journal = iter(records), iter(journal)
    previous = {}
    for row in rows:
        try:
            observed, entered, returned = next(records), next(journal), next(journal)
        except StopIteration as error:
            raise ValueError("Missing native call or journal record") from error
        same(observed, expected_record(row), "Complete observed call differs: " + row["name"])
        same(entered, enter_record(row), "Call entry journal differs: " + row["name"])
        same(returned, return_record(observed), "Call return journal differs: " + row["name"])
        if row["chain"] is not None:
            state = observed["roots"][2]
            before = bytes.fromhex(state["before_hex"])[state["offset"]:]
            after = bytes.fromhex(state["after_hex"])[state["offset"]:]
            if row["chain"] in previous:
                require(before == previous[row["chain"]], "Actual lifecycle state discontinuity")
            previous[row["chain"]] = after
    sentinel = object()
    require(next(records, sentinel) is sentinel and next(journal, sentinel) is sentinel,
            "Unexpected trailing native records")
    return counters(rows)


def json_lines(path, compressed=False):
    opener = gzip.open if compressed else open
    with opener(path, "rb") as stream:
        for line in stream:
            require(line.endswith(b"\n") and len(line) <= 2_000_000, "Malformed or excessive trace row")
            value = read_json(line)
            require(canonical(value) == line, "Trace rows must use canonical JSON")
            yield value


def worker(build_path, output):
    require(not sys.flags.optimize, "Assertions required")
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    build_path = Path(build_path).resolve()
    report = dict(status="FAIL", actual_subject_calls=0)
    calls = 0
    try:
        build = read_json(build_path.read_bytes())
        require(build_path == Path(build["output"]) / "report.json", "Build report path differs")
        loaded = native.Loaded(build)
        before_text = loaded.check()
        rows = cases.catalog()
        previous = {}
        with gzip.open(output / "trace.jsonl.gz", "wb", compresslevel=6) as trace, open(output / "journal.jsonl", "wb") as journal:
            for row in rows:
                inputs = list(row["before"])
                if row["chain"] in previous:
                    inputs[2] = previous[row["chain"]]
                    require(inputs[2] == row["before"][2], "Actual native lifecycle diverged before call")
                with ExitStack() as stack:
                    views = []
                    for i, raw in enumerate(inputs):
                        view = GuardedView(raw, readonly=i == 0, salt=cases.SALTS[i], guard_end=True)
                        stack.callback(view.close)
                        views.append(view)
                    # Written before entering native code, including failures that trap.
                    journal.write(canonical(enter_record(row))); journal.flush()
                    status = loaded.function(*[value for view in views for value in (view.address, view.length)])
                    calls += 1
                    roots = []
                    for i, view in enumerate(views):
                        observed = view.mapping[view.prefix:view.prefix + view.accessible_size]
                        roots.append(dict(role=cases.ROLES[i], logical_bytes=view.length,
                            mapped_bytes=view.accessible_size, offset=view.offset, readonly=view.readonly,
                            exact_end_guard_page=view.guard_end, before_hex=view.initial.hex(), after_hex=observed.hex()))
                        if i == 2 and row["chain"] is not None:
                            previous[row["chain"]] = observed[view.offset:]
                    record = dict(**fixed_metadata(row), status=status, roots=roots)
                    trace.write(canonical(record)); trace.flush()
                    journal.write(canonical(return_record(record))); journal.flush()
                    same(record, expected_record(row), "Actual native roots or status differ: " + row["name"])
        after_text = loaded.check()
        derived = replay_records(json_lines(output / "trace.jsonl.gz", True), json_lines(output / "journal.jsonl"), rows)
        require(derived["actual_subject_calls"] == calls, "Actual return count differs")
        report = dict(schema=SCHEMA + ".worker", status="PASS", output=str(output), build=identity(build_path),
            catalog=cases.catalog_identity(rows), counters=derived,
            artifacts={name: identity(output / name) for name in ("trace.jsonl.gz", "journal.jsonl")},
            subject_library_loads=1, loaded_complete_text_before_sha256=before_text,
            loaded_complete_text_after_sha256=after_text, guest_executions=0,
            default_runtime_changed=False, full_linux_acceptance="HOLD")
    except BaseException as error:
        report.update(status="FAIL", actual_subject_calls=calls, error=repr(error))
        raise
    finally:
        save(output / "report.json", report)
    return report


def run_artifacts(output):
    observed = {str(p.relative_to(output)) for p in output.rglob("*") if p.is_file()
                and not p.is_relative_to(output / "build") and p != output / "report.json"}
    require(observed == RUN_FILES, "Required execution artifact set differs")
    return {name: identity(output / name) for name in sorted(RUN_FILES)}


def replay_summary(rows):
    return dict(status="PASS", catalog_sha256=cases.catalog_identity(rows)["sha256"],
                reconstructed_calls=len(rows), new_subject_calls=0, new_subject_compiler_invocations=0,
                new_gate_calls=0, exact_catalog_reconstruction=True, complete_mapping_postimages=True)


def replay(report_path):
    report_path = Path(report_path).resolve()
    report = read_json(report_path.read_bytes())
    require(type(report) is dict and set(report) == REPORT_KEYS, "Execution report fields differ")
    output = report_path.parent
    require(report_path.name == "report.json" and report["output"] == str(output) and
            report["schema"] == SCHEMA and report["status"] == "PASS", "Execution report not accepted")
    same(report["artifacts"], run_artifacts(output), "Execution artifact identities differ")
    build_path = output / "build/report.json"
    same(report["build"], identity(build_path), "Execution build identity differs")
    build = read_json(build_path.read_bytes())
    require(build["output"] == str(output / "build"), "Execution uses another build directory")
    parsed = native.verify_build(build)
    rows = cases.catalog()
    catalog = cases.catalog_identity(rows)
    observed = output / "observations"
    worker_path = observed / "report.json"
    same(report["worker"], identity(worker_path), "Worker receipt identity differs")
    worker_report = read_json(worker_path.read_bytes())
    text_sha = sha(parsed["sections"][".text"]["data"])
    expected_worker = dict(schema=SCHEMA + ".worker", status="PASS", output=str(observed), build=identity(build_path),
        catalog=catalog, counters=counters(rows),
        artifacts={name: identity(observed / name) for name in ("trace.jsonl.gz", "journal.jsonl")},
        subject_library_loads=1, loaded_complete_text_before_sha256=text_sha,
        loaded_complete_text_after_sha256=text_sha, guest_executions=0,
        default_runtime_changed=False, full_linux_acceptance="HOLD")
    same(worker_report, expected_worker, "Worker counts, source binding, or loaded-text receipt differ")
    command = read_json((output / "worker-command.json").read_bytes())
    expected_command = dict(argv=[build["tools"]["python"]["path"], "-I", "-S", "-B", str(SCRIPT),
        "--worker", "--build-report", str(build_path), "--output", str(observed)],
        environment={"PATH": "/usr/bin:/bin"}, inputs=[identity(SCRIPT), identity(build_path)],
        exit_code=0, stdout=identity(output / "worker.stdout"), stderr=identity(output / "worker.stderr"))
    same(command, expected_command, "Worker command, input, or exit status differs")
    require(not (output / "worker.stderr").read_bytes(), "Native worker diagnostics")
    same(read_json((output / "worker.stdout").read_bytes()), dict(status="PASS", actual_subject_calls=len(rows)),
         "Worker completion output differs")
    actual = replay_records(json_lines(observed / "trace.jsonl.gz", True), json_lines(observed / "journal.jsonl"), rows)
    same(report["counters"], actual, "Saved native counters differ from all observed calls")
    same(report["catalog"], catalog, "Saved catalog differs from original obligations")
    expected_replay = replay_summary(rows)
    same(report["saved_replay"], expected_replay, "Saved replay metadata differs")
    same({key: report[key] for key in ("guest_executions", "default_runtime_changed", "full_linux_acceptance")},
         dict(guest_executions=0, default_runtime_changed=False, full_linux_acceptance="HOLD"), "Native scope differs")
    return expected_replay


def run(output, core, compiler_dir):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output))
    try:
        build = native.build(output / "build", core, compiler_dir)
        build_path = output / "build/report.json"
        argv = [build["tools"]["python"]["path"], "-I", "-S", "-B", str(SCRIPT),
                "--worker", "--build-report", str(build_path), "--output", str(output / "observations")]
        env = {"PATH": "/usr/bin:/bin"}
        completed = subprocess.run(argv, capture_output=True, env=env, timeout=300)
        (output / "worker.stdout").write_bytes(completed.stdout)
        (output / "worker.stderr").write_bytes(completed.stderr)
        save(output / "worker-command.json", dict(argv=argv, environment=env, inputs=[identity(SCRIPT), identity(build_path)],
            exit_code=completed.returncode, stdout=identity(output / "worker.stdout"), stderr=identity(output / "worker.stderr")))
        require(completed.returncode == 0 and not completed.stderr, "Native worker failed: " + completed.stderr.decode(errors="replace"))
        rows = cases.catalog()
        report.update(status="PASS", build=identity(build_path), worker=identity(output / "observations/report.json"),
            artifacts=run_artifacts(output), catalog=cases.catalog_identity(rows), counters=counters(rows),
            saved_replay=replay_summary(rows), guest_executions=0, default_runtime_changed=False, full_linux_acceptance="HOLD")
        save(output / "report.json", report)
        replay(output / "report.json")
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        save(output / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--core", type=Path)
    parser.add_argument("--compiler-dir", type=Path)
    parser.add_argument("--worker", action="store_true")
    parser.add_argument("--build-report", type=Path)
    parser.add_argument("--replay", type=Path)
    parser.add_argument("--replay-output", type=Path)
    args = parser.parse_args()
    if args.worker:
        require(args.output is not None and args.build_report is not None, "Worker needs exact build and output")
        result = worker(args.build_report, args.output)
        print(canonical(dict(status="PASS", actual_subject_calls=result["counters"]["actual_subject_calls"])).decode(), end="")
    elif args.replay:
        result = replay(args.replay)
        if args.replay_output:
            save(args.replay_output, result)
        print(canonical(result).decode(), end="")
    else:
        require(args.output is not None and args.core is not None and args.compiler_dir is not None, "Native run needs compilers and output")
        result = run(args.output, args.core, args.compiler_dir)
        print(canonical(dict(status=result["status"], report=str(args.output.resolve() / "report.json"), counters=result["counters"])).decode(), end="")


if __name__ == "__main__":
    main()
