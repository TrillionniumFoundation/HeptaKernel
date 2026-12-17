#!/usr/bin/env python3
"""Read surviving original classifier streams and inputs after tmpfs loss.

This is a new file-custody inspection. It does not replace the missing
original object/report bytes or rerun the earlier independent object review.
"""
from pathlib import Path
import hashlib
import json
import os
import stat

ROOT = Path("/workspace/scratch/8180d1087e74/heptakernel-8180")
OUT = ROOT / "vm-mapping-class-recovery-seal"
STDOUT = ROOT / "vm-mapping-class-compile-work/run-01.stdout"
STDERR = ROOT / "vm-mapping-class-compile-work/run-01.stderr"
MISSING_BUILD = Path("/tmp/heptakernel-8180-analysis/vm-mapping-class-original-compile-01")
MISSING_REVIEW = Path("/tmp/heptakernel-8180-analysis/mapping-class-compile-seal")
SOURCE_STDOUT = {"bytes": 100204,
    "sha256": "a2d6c025322f7673c707d35eadf01a2796a633ae70e044d1165db498423f5569",
    "git_blob": "9aff9e208a7662cf2330ca676e4df12f3fe26f90"}
MISSING_REPORT = {"bytes": 117340,
    "sha256": "d6efe79295c33d5aca3a904de5b77409abfef2aa465d6d7c6025e8cec6bd8556",
    "git_blob": "3a2d1a1e432743152490ca877cf2875b866d219c"}
REVIEW_SOURCE = {"bytes": 17019,
    "sha256": "a79fb87753fdd64f13c6a86cf888a053784dd872300a17bee03d6ac3a2fca2af",
    "git_blob": "58c574e1946d61768683dbb07f1998cad22d069c"}

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def regular(path):
    need(path.is_file() and not path.is_symlink() and stat.S_ISREG(path.lstat().st_mode), "regular input: " + str(path))
    return path.read_bytes()

def exact_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
        parse_constant=lambda value: (_ for _ in ()).throw(ValueError("non-finite JSON")))

def projection(row):
    return {key: row[key] for key in ("bytes", "sha256", "git_blob")}

def save(path, raw):
    created = False
    try:
        with path.open("xb") as stream:
            created = True
            need(stream.write(raw) == len(raw), "complete write")
        path.chmod(0o600)
        need(regular(path) == raw, "complete self read")
    except BaseException:
        if created:
            path.unlink(missing_ok=True)
        raise

def main():
    need(not MISSING_BUILD.exists() and not MISSING_REVIEW.exists(), "this report describes the observed missing tmpfs directories")
    raws = {}
    def take(path, expected=None):
        raw = regular(path)
        if expected is not None:
            need(identity(raw) == projection(expected), "changed original bytes: " + str(path))
        if path in raws:
            need(raws[path] == raw, "same input changed")
        else:
            raws[path] = raw
        return raw
    original = take(STDOUT, SOURCE_STDOUT)
    need(take(STDERR) == b"", "original outer stderr")
    report = exact_json(original)
    need(report["schema"] == "heptakernel.linux-vm-mapping-class-compile.v1" and report["status"] == "PASS",
         "the original printed receipt")
    need(report["native_compilations"] == report["compiler_invocation_attempts"]
         == report["compiler_successful_returns"] == 4 and len(report["commands"]) == 4,
         "four completed original calls as reported")
    need(report["source_input_count"] == 40 and report["compiler_input_count"] == 26
         and report["artifact_count"] == 82 and len(report["artifact_inventory"]) == 82,
         "complete recorded input and artifact inventories")
    need(report["complete_input_readback"] and report["command_streams_reread_unchanged"]
         and report["complete_artifact_inventory_rechecked"], "original reported complete readbacks")
    need([row["label"] for row in report["commands"]] ==
         ["data-compile-1", "data-compile-2", "exec-compile-1", "exec-compile-2"],
         "original reported call sequence")
    for row in report["commands"]:
        need(row["started"] is True and row["exit_code"] == 0
             and row["environment"] == {"PATH": ""} and row["stderr"]["bytes"] == 0,
             "original command attribution")
    inputs = {}
    for group in ("source_inputs", "compiler_inputs"):
        for name, row in report[group].items():
            path = Path(row["path"])
            raw = take(path, row)
            inputs[group + "/" + name] = {"original_path": str(path), **identity(raw),
                "original_mode": oct(stat.S_IMODE(path.stat().st_mode))}
    need(len(inputs) == 66, "all surviving original source and compiler inputs")
    tools = {}
    for name, row in report["tools"].items():
        path = Path(row["path"])
        if path.is_file() and not path.is_symlink():
            raw = regular(path)
            tools[name] = {"current_path": str(path), **identity(raw),
                           "matches_recorded_bytes": identity(raw) == projection(row)}
        else:
            tools[name] = {"current_path": str(path), "missing": True}
    source_path = OUT / "earlier-review-source-recovered-from-tool-input.py"
    source_raw = take(source_path, REVIEW_SOURCE)
    observation_path = OUT / "earlier-review-exit-observation.json"
    observation = exact_json(take(observation_path))
    need(observation["status"] == "LOCAL_DATA_REVIEW_EXIT_0_RAW_RECEIPT_NOT_EXPORTED",
         "the earlier exit observation retains its evidence boundary")
    scanned_sizes = {117340, 1384}
    wanted_blobs = {MISSING_REPORT["git_blob"], "064f33559b77fb4562941463ab8182cb15aeda24",
                    "d4b9970764adb347e05e450c7703f278e93c01ff"}
    found, candidates = [], 0
    for base, dirs, files in os.walk(ROOT, followlinks=False):
        dirs[:] = [name for name in dirs if name != ".git" and not (Path(base) / name).is_symlink()]
        for name in files:
            path = Path(base) / name
            if path.is_symlink() or not path.is_file():
                continue
            if path.stat().st_size in scanned_sizes:
                candidates += 1
                raw = regular(path)
                ident = identity(raw)
                if ident["git_blob"] in wanted_blobs:
                    found.append({"path": str(path), **ident})
    need(not found, "found actual original artifact elsewhere; use it instead of declaring loss")
    own_raw = take(Path(__file__))
    for path, raw in raws.items():
        need(regular(path) == raw, "final original byte readback: " + str(path))
    result = {
        "schema": "heptakernel.linux-vm-mapping-class-surviving-file-custody.v1",
        "status": "SURVIVING_ORIGINAL_STREAM_AND_INPUTS_VERIFIED_ARTIFACTS_UNAVAILABLE",
        "inspection_script": identity(own_raw),
        "original_compiler_observer_stdout": {"path": str(STDOUT), **identity(original)},
        "original_compiler_observer_stderr": {"path": str(STDERR), **identity(raws[STDERR])},
        "stdout_is_actual_original_printed_complete_compact_JSON": True,
        "original_stdout_bytes_reserialized": False,
        "missing_pretty_report_identity_from_prior_observation": MISSING_REPORT,
        "pretty_report_regenerated_from_stdout": False,
        "original_reported_compiler_attempts": 4,
        "original_reported_successful_compiler_returns": 4,
        "original_reported_artifacts": 82,
        "surviving_inputs": inputs,
        "surviving_input_count": 66,
        "current_original_tool_observations": tools,
        "reported_objects": {key: {"reported_original_identity": projection(row["original_object"]),
                                  "archived_original_bytes": False}
                             for key, row in report["component_objects"].items()},
        "original_objects_available": False,
        "complete_original_artifact_archive_available": False,
        "missing_original_directories": [str(MISSING_BUILD), str(MISSING_REVIEW)],
        "persistent_copy_search": {"root": str(ROOT), "excluded_symlink_directories_and_git": True,
                                  "candidate_files_with_expected_size": candidates,
                                  "exact_original_artifact_matches": found},
        "earlier_reviewer_source_recovery": {
            "source": identity(source_raw),
            "method": "exact successful apply_patch tool-input recovery",
            "original_tmp_file_comparison_possible_after_reset": False,
            "executed_again": False},
        "earlier_exit_observation": identity(raws[observation_path]),
        "earlier_independent_review_raw_report_available": False,
        "earlier_independent_review_report_regenerated": False,
        "all_surviving_selected_input_and_stream_bytes_final_reread": True,
        "all_selected_files": {str(path): identity(raw) for path, raw in raws.items()},
        "execution_in_this_inspection": {
            "compiler_calls": 0, "linker_calls": 0, "objdump_calls": 0, "Analyzer_calls": 0,
            "HIA_source_model_calls": 0, "subject_entries": 0, "provider_entries": 0,
            "library_loads": 0, "guest_runs": 0, "earlier_review_reruns": 0},
        "runtime_activation": False,
        "full_linux_acceptance": "HOLD",
    }
    raw = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
    save(OUT / "recovery-report.json", raw)
    print(json.dumps({"status": result["status"], "report": identity(raw),
                      "surviving_inputs": 66, "original_artifacts_available": False}, sort_keys=True))

if __name__ == "__main__":
    main()
