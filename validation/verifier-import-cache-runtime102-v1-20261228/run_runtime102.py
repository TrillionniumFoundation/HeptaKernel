#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose/verify runtime102 through original CLIs, then compare retained bytes."""
from pathlib import Path
import hashlib, importlib.util, json, os, subprocess, sys, time
assert __debug__ and not sys.flags.optimize
TASK = Path("/home/qq/heptakernel-b6dee9659703/verifier-opt-r1")
BASE = TASK.parent
REPO = TASK / "repo"
OUT = TASK / "runtime102-compatibility-r1"
BUILDER = REPO / "tools/build_disk_init_anon_config_runtime_v1.py"
COMPARATOR = REPO / "validation/verifier-import-cache-v1-20261228/run_full_build.py"
BASELINE = BASE / "runtime102-r1/report.json"
COMPONENT = OUT / "config-native-r1/report.json"
REPLAY = OUT / "config-replay-r1.json"
RUNTIME = OUT / "build-r2"
def digest(path):
    raw = Path(path).read_bytes()
    return dict(path=str(Path(path).resolve()), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
def save(path, data):
    with Path(path).open("x") as stream:
        json.dump(data, stream, sort_keys=True, indent=2)
        stream.write("\n")
assert digest(COMPARATOR)["sha256"] == "18e17fd352ce5999d6d81467f48aa3640ba52ca75cc51ebda22db3e94c362bd5"
spec = importlib.util.spec_from_file_location("retained_byte_comparator", COMPARATOR)
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)
old = json.loads(BASELINE.read_bytes())
component = json.loads(COMPONENT.read_bytes())
replay = json.loads(REPLAY.read_bytes())
assert old["status"] == "BUILT" and old["native_linked_object_count"] == 102
assert component["status"] == replay["status"] == "PASS"
assert not component["source_only"]
assert (component["native_calls"], component["incorrect_calls"]) == (246, 7)
assert (replay["saved_native_calls"], replay["saved_incorrect_calls"], replay["complete_before_after_bytes_checked"]) == (246, 7, 31590624)
assert replay["new_native_calls"] == replay["new_compiler_invocations"] == 0
frozen = json.loads((TASK / "publication-manifest.json").read_bytes())
frozen_before = {row["path"]: digest(REPO / row["path"]) for row in frozen["files"]}
for row in frozen["files"]:
    assert frozen_before[row["path"]]["bytes"] == row["bytes"]
    assert frozen_before[row["path"]]["sha256"] == row["sha256"]
inputs = {name: digest(path) for name, path in dict(original102=BASELINE,
    rebuilt101=TASK / "full-build-r2/runtime/report.json", component=COMPONENT,
    replay=REPLAY, original_configuration=Path(old["component_report"]["path"]),
    original_component_replay=Path(old["component_saved_replay"]["path"]),
    builder=BUILDER, comparator=COMPARATOR).items()}
assert inputs["builder"]["sha256"] == "5883fab0cedc8cd8e8e227fbac8c852bbef82c17196c05d51a9230b8de833256"
original_component = json.loads(Path(old["component_report"]["path"]).read_bytes())
config_equal = compare.compare_file(
    original_component["graphs"]["production"]["compiled"]["path"],
    component["graphs"]["production"]["compiled"]["path"])
assert config_equal["complete_bytes_equal"]
result = dict(schema="heptakernel.import-cache-runtime102-full-qualification.v1",
    status="BUILDING", inputs_before=inputs, steps=[],
    component_acquisition=dict(production_calls=246, incorrect_variant_calls=7,
        hia_compiler_invocations=component["compiler_invocations"],
        prelink_invocations=component["prelink_invocations"]),
    component_saved_replay=dict(saved_production_calls=246, saved_incorrect_calls=7,
        complete_before_after_bytes=31590624, new_native_calls=0, new_compiler_invocations=0),
    configuration_object_complete_bytes_equal=config_equal,
    original_builder_modified=False, original_static_gates_modified=False,
    old_reports_or_inputs_rewritten=False, prior_21_file_package_rewritten=False,
    guest_executions=0, privileged_executions=0, default_runtime_installed=False,
    runtime_qualified=False, full_linux_acceptance="HOLD")
env = dict(os.environ, TMPDIR=str(OUT / "tmp"), PYTHONUNBUFFERED="1")
def execute(label, argv):
    stdout, stderr = OUT / (label + ".stdout"), OUT / (label + ".stderr")
    start = time.perf_counter_ns()
    with stdout.open("xb") as out, stderr.open("xb") as err:
        process = subprocess.run(argv, cwd=REPO, env=env, stdout=out, stderr=err, timeout=2400)
    receipt = dict(label=label, argv=argv, cwd=str(REPO), returncode=process.returncode,
        wall_ns=time.perf_counter_ns()-start, stdout=digest(stdout), stderr=digest(stderr))
    result["steps"].append(receipt)
    save(OUT / (label + "-receipt.json"), receipt)
    print(json.dumps(dict(stage=label, returncode=process.returncode,
        wall_seconds=receipt["wall_ns"]/1e9), sort_keys=True), flush=True)
    assert process.returncode == 0, (label, stderr.read_text()[-8000:])
def comparisons():
    new_path = RUNTIME / "report.json"
    new = json.loads(new_path.read_bytes())
    assert new["status"] == "BUILT" and new["native_linked_object_count"] == 102
    assert new["all_sources_tools_objects_and_images_reread"] is True
    assert new["hia_compiler_invocations"] == new["new_native_calls"] == new["guest_executions"] == 0
    assert new["runtime_qualified"] is False and new["default_runtime_installed"] is False
    assert new["baseline_report"] == inputs["rebuilt101"] and new["component_report"] == inputs["component"]
    assert new["component_saved_replay"] == inputs["replay"]
    objects = []
    a, b = old["inventory_extension"], new["inventory_extension"]
    assert len(a["object_paths"]) == len(b["object_paths"]) == len(a["object_sha256"]) == len(b["object_sha256"]) == 102
    for i, (left, right, before_sha, after_sha) in enumerate(zip(a["object_paths"], b["object_paths"],
            a["object_sha256"], b["object_sha256"], strict=True)):
        row = compare.compare_file(left, right)
        assert row["before"]["sha256"] == before_sha and row["after"]["sha256"] == after_sha
        row["index"] = i
        objects.append(row)
    images = {}
    for key in ("linked", "image"):
        left, right = old["executable"][key], new["executable"][key]
        assert digest(left["path"]) == left and digest(right["path"]) == right
        images[key] = compare.compare_file(left["path"], right["path"])
    before_sources, after_sources = old["source_inputs"], new["source_inputs"]
    added = sorted(set(after_sources)-set(before_sources))
    removed = sorted(set(before_sources)-set(after_sources))
    changed = sorted(name for name in set(before_sources)&set(after_sources)
        if before_sources[name]["sha256"] != after_sources[name]["sha256"])
    patch = json.loads((TASK / "import-closure-patch.json").read_bytes())
    assert added == ["tools/hia_python_imports.py"] and not removed
    assert changed == sorted(row["path"] for row in patch["files"])
    for report, source_rows in ((old, before_sources), (new, after_sources)):
        for relative, identity in source_rows.items():
            actual = digest(Path(report["output"]) / "inputs" / relative)
            assert actual["bytes"] == identity["bytes"] and actual["sha256"] == identity["sha256"]
    for relative, identity in after_sources.items():
        assert digest(REPO / relative) == identity
    comparison = dict(schema="heptakernel.import-cache-runtime102-byte-comparison.v1",
        original_report=digest(BASELINE), rebuilt_report=digest(new_path), object_count=102,
        objects=objects, images=images, all_complete_objects_equal=all(r["complete_bytes_equal"] for r in objects),
        all_object_text_equal=all(r["text_equal"] for r in objects),
        all_complete_images_equal=all(r["complete_bytes_equal"] for r in images.values()),
        all_image_load_segments_equal=all(r["load_segments_equal"] for r in images.values()),
        baseline_source_count=len(before_sources), rebuilt_source_count=len(after_sources),
        added_sources=added, removed_sources=removed, changed_sources=changed)
    save(OUT / "runtime102-byte-comparison.json", comparison)
    return new_path, comparison
try:
    execute("build-r2", [sys.executable, "-I", "-S", "-B", str(BUILDER),
        "--baseline-report", inputs["rebuilt101"]["path"], "--config-report", str(COMPONENT),
        "--config-replay-report", str(REPLAY), "--output", str(RUNTIME)])
    before_verify = digest(RUNTIME / "report.json")
    execute("verify-r2", [sys.executable, "-I", "-S", "-B", str(BUILDER),
        "--verify-only", str(RUNTIME / "report.json")])
    assert digest(RUNTIME / "report.json") == before_verify
    new_path, comparison = comparisons()
    assert all(digest(row["path"]) == row for row in inputs.values())
    assert frozen_before == {name:digest(REPO/name) for name in frozen_before}
    result.update(status="PASS" if comparison["all_complete_objects_equal"] and comparison["all_complete_images_equal"] else "DIFFERENT",
        original_full_102_builder_gate_passed=True, separate_original_102_verify_only_passed=True,
        runtime102_report=digest(new_path), byte_comparison=digest(OUT/"runtime102-byte-comparison.json"),
        all_complete_objects_equal=comparison["all_complete_objects_equal"],
        all_complete_images_equal=comparison["all_complete_images_equal"],
        all_image_load_segments_equal=comparison["all_image_load_segments_equal"],
        frozen_21_file_identities_reread=True)
except BaseException as error:
    result.update(status="FAIL", error=repr(error))
    raise
finally:
    save(OUT / "final-report.json", result)
print(json.dumps(dict(status=result["status"], report=str(OUT/"final-report.json")),sort_keys=True),flush=True)
if result["status"] != "PASS":
    raise SystemExit(2)
