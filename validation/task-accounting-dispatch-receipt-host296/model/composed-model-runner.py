"""Validation tool: frozen receipt reference composed with fixed245 byte models."""
from pathlib import Path
import argparse
import ast
import collections
import hashlib
import importlib.util
import json
import os
import resource
import signal
import sys
import time
import traceback

BASE = Path("/workspace/scratch/284970d60e09")
HERE = BASE / "receipt294-composed-model"
REFERENCE = BASE / "task-dispatch-receipt-reference294/source/tests/task_accounting_dispatch_receipt_oracle.py"
ABSTRACT = BASE / "task-dispatch-receipt-reference294/model-attempt01/results/pure-data-model-report.json"
CONTRACT = BASE / "capture-accounting-protocol-design/revision4/phase-contract.md"
MODELS = Path("/tmp/heptakernel-284970-supplied-interval-build245-preparation/source-root/tests")
PINS = {
    REFERENCE: "3251c2cd89968ce56a503384de8d80cac7d727208070f96969024eb029f4beff",
    ABSTRACT: "bdd5f35f429a41b534a06d4b39c1d8eb59fb4da443aa861071f258b0bb38c162",
    CONTRACT: "38fed324cf196e378a0b9e8d619a33134c7f112ceff3311dd2c5fa070f226fec",
    MODELS / "task_accounting_supplied_interval_oracle.py": "ba2b37200fb6635475a9605a0ba2b4e4e23c9de7d08dd0f24bce84e3cc150bfc",
    MODELS / "task_accounting_owned_group_oracle.py": "c08f0ac4ae388b5ccdffb3d487d96532477c360c9ad9c5af9acea1ccd5875d8d",
    MODELS / "task_accounting_leaf_oracle.py": "91ffcb4a4be29975f8e0ccbee37694567f9aee1ca740fbdd5cbb211dac9cc429",
    MODELS / "task_group_accounting_oracle.py": "2ec58b74bcc6c245c1d407e46b9d2a80c757a15652fefa7c80468d282eb5a4bc",
}
MAX = (1 << 64) - 1


def need(condition, message):
    if not condition:
        raise AssertionError(message)


def identity(path):
    raw = path.read_bytes()
    return {"path": str(path), "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
            "mode": oct(path.stat().st_mode & 0o777)}


def save_json(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def source_ids():
    rows = []
    for path, digest in PINS.items():
        need(path.is_file() and not path.is_symlink(), "ordinary pinned source/data file")
        row = identity(path)
        need(row["sha256"] == digest, "pinned bytes: " + str(path))
        rows.append(row)
    rows.append(identity(Path(__file__).resolve()))
    return rows


def load_exact(name, path):
    need(not Path(importlib.util.cache_from_source(str(path))).exists(),
         "no unbound project bytecode cache")
    spec = importlib.util.spec_from_file_location(name, path)
    need(spec is not None and spec.loader is not None, "source module loader")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    need(Path(module.__file__).resolve() == path.resolve(), "exact loaded module path")
    return module


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--expected-source-sha256", required=True)
    args = parser.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and
         not sys.flags.optimize, "run -I -S -B without -O")
    need(sys.version_info[:2] == (3, 12), "reviewed Python3.12 environment")
    need(identity(Path(__file__).resolve())["sha256"] == args.expected_source_sha256,
         "driver source binding")
    initial = source_ids()
    abstract = json.loads(ABSTRACT.read_bytes())
    need(abstract["status"] == "PURE_DATA_MODEL_PASS" and len(abstract["records"]) == 185,
         "frozen abstract185 source")
    all_rows = abstract["records"]
    synthetic = [r["index"] for r in all_rows if r["synthetic_provider_reply"]]
    dependent = [r["index"] for r in all_rows if r["synthetic_control_history_dependency"]]
    need(synthetic == [33] + list(range(164, 173)), "exact10 synthetic exclusions")
    need(dependent == list(range(34, 45)), "exact11 dependent exclusions")
    selected = [r for r in all_rows if r["index"] not in set(synthetic + dependent)]
    indices = [r["index"] for r in selected]
    need(indices == list(range(33)) + list(range(45, 164)) + list(range(173, 185)),
         "complete164 selection without discretionary drops")
    args.output.mkdir(parents=True, exist_ok=False)
    save_json(args.output / "selection.json",
              {"schema": "heptakernel.dispatch-receipt-composed-selection.v1",
               "abstract_identity": identity(ABSTRACT), "selected_indices": indices,
               "excluded_synthetic_indices": synthetic, "excluded_dependent_indices": dependent,
               "planned_entries": 164, "planned_success": 51, "planned_refusal": 113,
               "planned_direct245_entries": 35,
               "private_expected_values": "recomputed from actual pinned245 model; no fixture after-scratch",
               "history_rule": "initialize each pair once; reuse all actual public/work values thereafter"})
    blocked = []
    def audit(event, values):
        if (event == "subprocess.Popen" or event == "ctypes.dlopen" or
                event == "os.system" or event.startswith("os.exec") or
                event.startswith("os.spawn") or event in ("os.fork", "os.forkpty") or
                event.startswith("socket.")):
            blocked.append(event)
            raise RuntimeError("composed-model denied process/dlopen/network: " + event)
    sys.addaudithook(audit)
    resource.setrlimit(resource.RLIMIT_AS, (268435456, 268435456))
    for path in PINS:
        if path.suffix == ".py":
            need(not Path(importlib.util.cache_from_source(str(path))).exists(),
                 "no cached project bytecode for " + str(path))
    ref = load_exact("_receipt294_reference_composed", REFERENCE)
    interval = load_exact("_receipt294_fixed_interval245",
                          MODELS / "task_accounting_supplied_interval_oracle.py")
    coordinator, leaf, group = interval.COORDINATOR, interval.COORDINATOR.LEAF, interval.COORDINATOR.GROUP
    for module, filename in ((coordinator, "task_accounting_owned_group_oracle.py"),
                             (leaf, "task_accounting_leaf_oracle.py"),
                             (group, "task_group_accounting_oracle.py")):
        need(Path(module.__file__).resolve() == (MODELS / filename).resolve(),
             "exact transitive model path")
    need(source_ids() == initial, "sources unchanged after definition imports")
    measured = {}
    for label, module, names in (
        ("receipt", ref, ("initialize", "capture", "observe", "account")),
        ("interval245", interval, ("initialize", "advance")),
        ("coordinator229", coordinator, ("initialize", "apply", "collect")),
        ("leaf188", leaf, ("initialize", "apply", "snapshot")),
        ("group198", group, ("predict",))):
        for name in names:
            measured[getattr(module, name).__code__] = label + "." + name
    counts_by_function = collections.Counter({name: 0 for name in measured.values()})
    forbidden = set()
    for module in (ref, interval, coordinator, leaf, group):
        for name, value in vars(module).items():
            if callable(value) and hasattr(value, "__code__") and (
                    name in ("main", "run_campaign", "run_checks", "self_test", "cases") or
                    module is ref and name.startswith("_fixture")):
                forbidden.add(value.__code__)
    violations = []
    def profile(frame, event, value):
        if event != "call":
            return
        code = frame.f_code
        if code in forbidden:
            violations.append({"file": code.co_filename, "function": code.co_name})
            raise RuntimeError("selftest/fixture entry is forbidden in composed stage")
        if code in measured:
            label = measured[code]
            counts_by_function[label] += 1
            if label.startswith("interval245."):
                need(frame.f_locals.get("provider_override") is None, "no provider override")
    counters = {"attempts": 0, "returns": 0, "raw_records": 0, "verified": 0,
                "successes": 0, "refusals": 0, "direct245_entries": 0,
                "direct245_returns": 0}
    records, pairs, pending = [], {}, None
    status, error = "COMPOSED_PURE_BYTE_MODEL_FAILED", None
    save_json(args.output / "execution-start.json",
              {"argv": sys.argv, "stdin": "not read", "source_before": initial,
               "python": identity(Path(sys.executable)), "version": sys.version,
               "uname": list(os.uname()), "address_space_bytes": 268435456,
               "deadline_seconds": 120, "numerical_functions_counted_by_python_profile": True,
               "profile_is_not_native_or_budget_qualification": True})
    trace = (args.output / "composed-records.jsonl").open("x", encoding="utf-8")
    journal = (args.output / "phase-journal.jsonl").open("x", encoding="utf-8")
    def emit(stream, value):
        stream.write(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    def phase(name, index):
        emit(journal, {"phase": name, "index": index, "counters": dict(counters)})
    def timeout(signum, frame):
        raise TimeoutError("120-second composed-model deadline")
    signal.signal(signal.SIGALRM, timeout)
    start = time.monotonic()
    need(sys.getprofile() is None, "fresh profile scope")

    signal.alarm(120)
    try:
        sys.setprofile(profile)
        for ordinal, original in enumerate(selected):
            need(not original["synthetic_provider_reply"] and
                 not original["synthetic_control_history_dependency"],
                 "selected source row must exclude all synthetic dependence")
            operation = original["operation"]
            payload = bytes.fromhex(original["input_hex"])
            expected_before = bytes.fromhex(original["record_before_hex"])
            expected_after = bytes.fromhex(original["expected_record_hex"])
            unit = ("history:" + original["history"] if original["history"] is not None
                    else "isolated:" + str(original["index"]))
            reused = unit in pairs
            if not reused:
                pairs[unit] = (expected_before, bytes.fromhex(original["work_before_hex"]))
            before_public, before_work = pairs[unit]
            need(before_public == expected_before, "history public continuity with abstract semantics")
            need(len(before_public) == 800 and len(before_work) == 2216 and
                 len(payload) == {"initialize": 256, "capture": 224,
                                  "observe": 112, "account": 64}[operation],
                 "exact ordinary record shapes")
            provider_log = []
            function_before = dict(counts_by_function)
            def provider(incoming, owner, work):
                counters["direct245_entries"] += 1
                log = {"input_hex": incoming.hex(), "owner_before_hex": owner.hex(),
                       "work_before_hex": work.hex(), "returned": False}
                provider_log.append(log)
                target = interval.initialize if operation == "initialize" else interval.advance
                code, owner_after, work_after, detail = target(incoming, owner, work)
                counters["direct245_returns"] += 1
                log.update({"returned": True, "status": code,
                            "owner_after_hex": owner_after.hex(),
                            "work_after_hex": work_after.hex(), "detail": detail})
                need(type(code) is int and 0 <= code <= MAX, "complete u64 model status")
                need(len(owner_after) == 480 and len(work_after) == 1416,
                     "exact original245 model result shape")
                need(detail["synthetic_return_override"] is None and
                     detail["synthetic_provider_control"] is False and
                     detail["native_subject_calls"] == 0,
                     "ordinary unmodified provider path, no override")
                return ref.ProviderReply(code, owner_after, work_after)
            pending = {"index": ordinal, "abstract_index": original["index"],
                       "name": original["name"], "operation": operation,
                       "history": original["history"], "pair_id": unit, "pair_reused": reused,
                       "input_hex": payload.hex(), "record_before_hex": before_public.hex(),
                       "work_before_hex": before_work.hex(),
                       "expected_status": original["expected_status"],
                       "expected_record_after_hex": expected_after.hex(),
                       "abstract_work_after_used_as_expected": False,
                       "returned": False}
            phase("ATTEMPT", ordinal)
            counters["attempts"] += 1
            target = getattr(ref, operation)
            result = (target(payload, before_public, before_work) if operation == "observe"
                      else target(payload, before_public, before_work, provider))
            counters["returns"] += 1
            pending.update({"returned": True, "actual_status": result.status,
                            "record_after_hex": result.record800.hex(),
                            "work_after_hex": result.work2216.hex(),
                            "reason": result.reason, "provider_model_records": provider_log,
                            "provider_function_entry_deltas":
                                {k: counts_by_function[k] - function_before[k]
                                 for k in counts_by_function},
                            "reference_provider_entries": list(result.reference_provider_entries),
                            "accounting_event_committed": result.accounting_event_committed,
                            "expected_accounting_event": original["expected_accounting_event"],
                            "numeric_seeded_state": original["numeric_seeded_state"],
                            "numeric_seed_history_dependency": original["numeric_seed_history_dependency"],
                            "synthetic_provider_reply": False,
                            "synthetic_control_history_dependency": False,
                            "native_entries": 0})
            phase("RETURN", ordinal)
            emit(trace, pending)
            counters["raw_records"] += 1
            records.append(dict(pending))
            phase("RAW", ordinal)
            need(result.status == original["expected_status"], "full-u64 status differs from abstract row")
            need(result.record800 == expected_after, "public800 differs from abstract row")
            need(len(result.work2216) == 2216, "complete composed private2216")
            need(len(provider_log) == original["expected_provider_calls"] ==
                 len(result.reference_provider_entries), "actual direct245 entry count")
            need(result.accounting_event_committed == original["expected_accounting_event"],
                 "new-accounting-event classification")
            if result.status:
                need(result.record800 == before_public, "ordinary refusal public preservation")
            if not provider_log:
                need(result.work2216 == before_work, "no-provider private preservation")
            pairs[unit] = (result.record800, result.work2216)
            counters["verified"] += 1
            counters["successes"] += int(result.status == 0)
            counters["refusals"] += int(result.status != 0)
            phase("VERIFIED", ordinal)
            pending = None
        need(counters["attempts"] == counters["returns"] == counters["raw_records"] ==
             counters["verified"] == 164, "all selected records completed")
        need((counters["successes"], counters["refusals"]) == (51, 113),
             "selected status inventory")
        need(counters["direct245_entries"] == counters["direct245_returns"] == 35,
             "original245 direct model call inventory")
        need(sum(v for k, v in counts_by_function.items() if k.startswith("receipt.")) == 164,
             "profiled reference entry count")
        need(sum(v for k, v in counts_by_function.items() if k.startswith("interval245.")) == 35,
             "profiled original245 entry count")
        need(not blocked and not violations, "no forbidden executions")
        need(source_ids() == initial, "every source/data byte remains fixed")
        status = "COMPOSED_PURE_BYTE_MODEL_PASS"
    except BaseException as exc:
        error = {"type": type(exc).__name__, "message": str(exc),
                 "traceback": traceback.format_exc()}
        if isinstance(exc, TimeoutError):
            status = "COMPOSED_PURE_BYTE_MODEL_TIMEOUT"
    finally:
        sys.setprofile(None)
        signal.alarm(0)
        trace.close()
        journal.close()
    after = source_ids()
    report = {"schema": "heptakernel.dispatch-receipt-composed-model-report.v1",
              "status": status, "error": error, "elapsed_seconds": time.monotonic() - start,
              "source_before": initial, "source_after": after,
              "selection": {"selected_indices": indices, "excluded_synthetic_indices": synthetic,
                            "excluded_dependent_indices": dependent},
              "counters": counters, "actual_function_entries": dict(counts_by_function),
              "blocked_events": blocked, "forbidden_function_violations": violations,
              "pending": pending, "records": records,
              "history_entries": sum(r["history"] is not None for r in records),
              "history_count": len({r["history"] for r in records if r["history"] is not None}),
              "pair_count": len(pairs), "pair_reuses": sum(r["pair_reused"] for r in records),
              "new_public_accounting_events": sum(r["accounting_event_committed"] for r in records),
              "final_pairs": {k: {"record_hex": v[0].hex(), "work_hex": v[1].hex()}
                              for k, v in pairs.items()},
              "scope": {"composed_models_only": True, "original245_models_called": True,
                        "model_counts_measured_with_python_profile": True,
                        "old_selftests_called": 0, "provider_overrides_used": False,
                        "abstract_fixture_after_scratch_reused": False,
                        "public_or_work_refreshes_in_history": 0,
                        "all_buffer_values_exact_shape": True,
                        "HIA_interpreted": False, "HIA_compiled": False,
                        "compiler_calls": 0, "decoder_calls": 0, "DSO_loads": 0,
                        "native_entries": 0, "guest_or_CI": False,
                        "scheduler_or_EOI_called": False,
                        "fault_alias_permission_probe": False,
                        "full_linux_acceptance": "HOLD"}}
    report["raw_identities"] = {"trace": identity(args.output / "composed-records.jsonl"),
                                "journal": identity(args.output / "phase-journal.jsonl"),
                                "selection": identity(args.output / "selection.json")}
    save_json(args.output / "composed-model-report.json", report)
    directory_fd = os.open(args.output, os.O_RDONLY)
    os.fsync(directory_fd)
    os.close(directory_fd)
    print(json.dumps({"status": status, "counters": counters,
                      "actual_function_entries": dict(counts_by_function),
                      "history_entries": report["history_entries"],
                      "history_count": report["history_count"],
                      "elapsed_seconds": report["elapsed_seconds"],
                      "report": identity(args.output / "composed-model-report.json"),
                      "native_entries": 0}, sort_keys=True))
    if error:
        sys.stderr.write(error["traceback"])
    return 0 if status == "COMPOSED_PURE_BYTE_MODEL_PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())


