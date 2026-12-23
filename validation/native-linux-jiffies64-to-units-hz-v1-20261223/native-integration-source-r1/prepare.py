"""Prepare supplied-HZ jiffies64 units integration by byte I/O and AST inspection only."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time
import traceback

FIELDS = ("bytes", "sha256", "git_blob", "mode")
DENIED = []
FORBIDDEN = {"os.system", "os.fork", "os.forkpty", "os.posix_spawn", "os.posix_spawnp",
             "os.exec", "os.spawn", "os.spawnv", "os.spawnve", "pty.spawn"}


def audit(event, args):
    if event in FORBIDDEN or event.startswith(("subprocess.", "ctypes.", "socket.")):
        DENIED.append({"event": event, "arguments": repr(args)})
        raise RuntimeError("preparation forbids machine/process activity")


sys.addaudithook(audit)


def byte_identity(raw, mode=0o644):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
            "mode": mode}


def stable_read(path):
    path = Path(path)
    assert path.is_absolute() and path.resolve(strict=True) == path
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and not path.is_symlink()
    raw = path.read_bytes()
    after = path.lstat()
    attributes = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    assert all(getattr(before, key) == getattr(after, key) for key in attributes)
    assert len(raw) == before.st_size
    return raw, byte_identity(raw, stat.S_IMODE(before.st_mode))


def regular_inventory(root):
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    names = []
    for directory, subdirectories, files in os.walk(root, followlinks=False):
        for name in subdirectories:
            path = Path(directory) / name
            assert stat.S_ISDIR(path.lstat().st_mode) and not path.is_symlink()
        for name in files:
            path = Path(directory) / name
            assert stat.S_ISREG(path.lstat().st_mode) and not path.is_symlink()
            names.append(path.relative_to(root).as_posix())
    assert len(names) == len(set(names))
    return set(names)


def write_exact(path, raw, mode):
    assert not path.exists() and not path.is_symlink()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(mode)
    actual, row = stable_read(path)
    assert actual == raw and row == byte_identity(raw, mode)
    return row


def emit(path, value):
    return write_exact(path, (json.dumps(value, sort_keys=True, indent=2) + "\n").encode(), 0o644)


def read_group(group, snapshot=None):
    root = Path(group["root"])
    expected = group["inputs"]
    assert regular_inventory(root) == set(expected)
    rows, contents = {}, {}
    for name, wanted in sorted(expected.items()):
        relative = Path(name)
        assert not relative.is_absolute() and ".." not in relative.parts
        raw, row = stable_read(root / name)
        assert row == wanted, (name, row, wanted)
        rows[name], contents[name] = row, raw
        if snapshot is not None:
            write_exact(snapshot / name, raw, row["mode"])
    return rows, contents


def whole_methods(raw, classes):
    source = raw.decode("utf-8")
    lines = source.splitlines(keepends=True)
    result = {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.ClassDef) and node.name in classes:
            for child in node.body:
                if isinstance(child, ast.FunctionDef) and child.name.startswith("test_"):
                    result[node.name + "." + child.name] = "".join(lines[child.lineno - 1:child.end_lineno])
    return result


def constant(source, name):
    rows = [node.value for node in ast.parse(source).body if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
    assert len(rows) == 1, name
    value = rows[0]
    if isinstance(value, ast.Call):
        assert isinstance(value.func, ast.Attribute) and isinstance(value.func.value, ast.Name)
        assert value.func.value.id == "json" and value.func.attr == "loads"
        assert len(value.args) == 1 and isinstance(value.args[0], ast.Constant)
        assert type(value.args[0].value) is str and not value.keywords
        return json.loads(value.args[0].value)
    return ast.literal_eval(value)


def inverse(candidate, parent, record):
    assert byte_identity(candidate) == record["after"]
    assert byte_identity(parent) == record["before"]
    result = candidate.decode("utf-8")
    for edit in reversed(record["edits"]):
        count = edit.get("count", 1)
        assert result.count(edit["new"]) == count
        result = result.replace(edit["new"], edit["old"])
    assert result.encode("utf-8") == parent
    return {"before": record["before"], "after": record["after"],
            "edits": len(record["edits"]), "whole_byte_inverse": True}


def inspect_sources(selection, bundle, delta, chosen, original):
    expected = selection["expected_inputs"]
    assert len(expected) == 260 and set(chosen) == set(expected)
    parse_rows = {}
    for name, raw in sorted(chosen.items()):
        if name.endswith(".py"):
            tree = ast.parse(raw, filename=name)
            parse_rows[name] = {"top_level_functions": sum(isinstance(n, ast.FunctionDef) for n in tree.body),
                                "top_level_classes": sum(isinstance(n, ast.ClassDef) for n in tree.body)}
    inverses = {}
    for row in delta["inverses"]:
        name = row["path"]
        inverses[name] = inverse(chosen[name], original[name], row)
    assert len(inverses) == 5 and delta["adapter_inverses"] == []
    adapter_paths = (
        "tests/linux_jiffies64_to_units_hz_native_cases.py",
        "tests/test_linux_jiffies64_to_units_hz_native_cases.py",
        "tests/fixtures/linux_jiffies64_to_units_hz_native_adapter/adapter-whole-inverse.json",
        "tests/fixtures/linux_jiffies64_to_units_hz_native_adapter/linux_nsecs_to_jiffies_hz_native_cases.py.txt",
        "tests/fixtures/linux_jiffies64_to_units_hz_native_adapter/linux_time64_native.0b8c.py.txt",
    )
    assert all(chosen[name] == original[name] for name in adapter_paths)
    classes = {"StaticAdmissionControls", "ThreeLeafIntegrationControls",
               "ClocksourceIntegrationControls", "Cyc2nsIntegrationControls",
               "MultShiftIntegrationControls", "LimitsIntegrationControls",
               "ClockeventIntegrationControls", "NsecsToJiffiesHzIntegrationControls"}
    controls = "tests/test_linux_time64_native_static.py"
    old_methods = whole_methods(original[controls], classes)
    current_methods = whole_methods(chosen[controls], classes)
    assert set(old_methods) == set(current_methods) and len(old_methods) == 126
    unchanged = sorted(name for name in old_methods if old_methods[name] == current_methods[name])
    changed_methods = sorted(set(old_methods) - set(unchanged))
    assert len(unchanged) == 123 and changed_methods == [
        "NsecsToJiffiesHzIntegrationControls.test_actual_nsecs_launcher_branch_collects_six_original_lists",
        "NsecsToJiffiesHzIntegrationControls.test_actual_nsecs_make_workflow_inverse_and_all_trigger_paths",
        "NsecsToJiffiesHzIntegrationControls.test_nsecs_full_inverse_and_all_prior_methods"]
    restored_controls = chosen[controls].decode("utf-8")
    for edit in reversed(delta["retained_method_extensions"]):
        assert restored_controls.count(edit["new"]) == 1
        restored_controls = restored_controls.replace(edit["new"], edit["old"], 1)
    assert whole_methods(restored_controls.encode(), classes) == old_methods
    prior114 = classes - {"NsecsToJiffiesHzIntegrationControls"}
    assert whole_methods(original[controls], prior114) == whole_methods(chosen[controls], prior114)
    assert len(whole_methods(chosen[controls], prior114)) == 114
    current_new = whole_methods(chosen[controls], {"Jiffies64UnitsIntegrationControls"})
    assert len(current_new) == 15
    retained_adapter_methods = {}
    for name, class_name in (
        ("tests/test_linux_clocksource_cyc2ns_native_cases.py", "ClocksourceCyc2nsNativeAdapterTests"),
        ("tests/test_linux_clock_mult_shift_native_cases.py", "ClockMultShiftNativeAdapterTests"),
    ):
        assert chosen[name] == original[name]
        methods = whole_methods(chosen[name], {class_name})
        assert len(methods) == 14
        retained_adapter_methods[name] = sorted(methods)
    units_independent = whole_methods(
        chosen["tests/test_linux_jiffies64_to_units_hz_native_cases.py"],
        {"Jiffies64ToUnitsNativeCasesControls"})
    assert len(units_independent) == 16
    units_source = whole_methods(chosen["tests/test_linux_jiffies64_to_units_hz_v1.py"],
                                 {"Jiffies64ToUnitsHzControls"})
    assert len(units_source) == 24
    helper = "tests/linux_time64_native_static.py"
    assert chosen[helper] == original[helper]
    assert byte_identity(chosen[helper], expected[helper]["mode"]) == delta["static_helper_unchanged"]
    assert byte_identity(chosen[helper])["git_blob"] == "8ee2dcae191015a71a8301a4559e853da09a16a6"
    native = chosen["tests/linux_time64_native.py"].decode()
    old_native = original["tests/linux_time64_native.py"].decode()
    old_components = constant(old_native, "COMPONENTS")
    assert len(old_components) == 18
    assert constant(native, "COMPONENTS") == old_components | {
        "jiffies64_to_units_hz": "linux_jiffies64_to_units_hz_v1"}
    assert constant(native, "CORPUS_MODULES") == constant(old_native, "CORPUS_MODULES") | {
        "jiffies64_to_units_hz": ("linux_jiffies64_to_units_hz_native_cases",
                                  "linux_jiffies64_to_units_hz_native_cases")}
    assert constant(native, "KINDS") == constant(old_native, "KINDS")
    assert constant(native, "RESULT_KINDS") == constant(old_native, "RESULT_KINDS")
    current_blocks = {node.name: ast.get_source_segment(native, node)
                      for node in ast.parse(native).body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
    parent_blocks = {node.name: ast.get_source_segment(old_native, node)
                     for node in ast.parse(old_native).body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
    assert set(current_blocks) == set(parent_blocks)
    changed = sorted(name for name in parent_blocks if parent_blocks[name] != current_blocks[name])
    assert changed == ["campaign_alignments", "source_paths"]
    assert len(parent_blocks) - len(changed) == 37
    launcher_path = "tools/run_linux_ktime_leaf_checks.py"
    before_launcher, after_launcher = original[launcher_path].decode(), chosen[launcher_path].decode()
    old_config = constant(before_launcher, "COMPONENTS")
    new_config = constant(after_launcher, "COMPONENTS")
    assert len(old_config) == 10 and set(new_config) - set(old_config) == {"jiffies64_to_units_hz"}
    assert {name:new_config[name] for name in old_config} == old_config
    entry = new_config["jiffies64_to_units_hz"]
    assert entry["tests"] == [["tests/test_linux_jiffies64_to_units_hz_v1.py",
                               "Jiffies64ToUnitsHzControls", 24]]
    assert (entry["expected_tests"], entry["expected_vectors"]) == (24,27122)
    assert entry["evidence_env"] is None and entry["evidence_kind"] == "jiffies64_units_globals"
    assert entry["source_commit"] == "a55480689d0832770c4980458c73572db2f70c87"
    entry_pins = constant(chosen[controls].decode(), "UNITS_ENTRY_PINS")
    assert set(entry["input_paths"]) == set(entry_pins) and len(entry_pins) == 28
    assert all(expected[name] == pin for name,pin in entry_pins.items())
    old_pin_table = constant(before_launcher, "SOURCE_PIN_TABLE")
    new_pin_table = constant(after_launcher, "SOURCE_PIN_TABLE")
    assert new_pin_table == old_pin_table | entry_pins
    assert (len(old_pin_table), len(new_pin_table)) == (159,171)
    before_functions = {node.name:ast.get_source_segment(before_launcher,node)
                        for node in ast.parse(before_launcher).body if isinstance(node,ast.FunctionDef)}
    after_functions = {node.name:ast.get_source_segment(after_launcher,node)
                       for node in ast.parse(after_launcher).body if isinstance(node,ast.FunctionDef)}
    assert len(before_functions) == 14 and set(after_functions) - set(before_functions) == {"jiffies64_units_evidence"}
    assert all(before_functions[name] == after_functions[name] for name in before_functions
               if name != "run_controls")
    body = after_functions["run_controls"]
    branch = ('        elif config["evidence_kind"] == "jiffies64_units_globals":\n'
              '            vectors, evidence, interpreter_counters = jiffies64_units_evidence(\n'
              '                namespaces, config, sys.modules.get(config["text_module"]))\n')
    assert body.count(branch) == 1 and body.replace(branch, "", 1) == before_functions["run_controls"]
    make_path = "tools/linux_time64_native.mk"
    old_make, new_make = original[make_path].decode(), chosen[make_path].decode()
    assert new_make[new_make.index("build-linux-time64-native:\n"):] == old_make[old_make.index("build-linux-time64-native:\n"):]
    workflow_path = ".github/workflows/native-linux-time64-values-v1.yml"
    old_workflow, new_workflow = original[workflow_path].decode(), chosen[workflow_path].decode()
    assert new_workflow[new_workflow.index("\npermissions:\n"):].replace(
        ", jiffies64_to_units_hz]", "]", 1) == old_workflow[old_workflow.index("\npermissions:\n"):]
    group35 = next(group for group in selection["groups"] if group["name"] == "units_adapter35")
    assert len(group35["inputs"]) == 35 and len(group35["use_paths"]) == 33
    assert set(group35["inputs"]) - set(group35["use_paths"]) == {
        "docs/native-linux-jiffies64-to-units-hz-native-adapter.md",
        "docs/native-linux-jiffies64-to-units-hz-v1-draft.md"}
    functional = {name:group35["inputs"][name] for name in group35["use_paths"]}
    assert constant(chosen[controls].decode(), "UNITS_SOURCE_PINS") == functional
    assert len(functional) == 33
    assert all(chosen[name] == original[name] for name in functional)
    active = constant(chosen[controls].decode(), "UNITS_CURRENT_FILES")
    assert set(active) == {"tests/linux_time64_native.py", "tools/run_linux_ktime_leaf_checks.py",
                          "tools/linux_time64_native.mk", ".github/workflows/native-linux-time64-values-v1.yml",
                          "docs/native-linux-jiffies64-to-units-hz-native-integration.md"}
    assert all(expected[name] == pin for name,pin in active.items())
    source = chosen[controls].decode()
    for table in ("CYC_SOURCE_PINS", "CYC_EXTRA_PINS", "CYC_CURRENT_FILES",
                  "MULT_SOURCE_PINS", "MULT_CURRENT_FILES", "SCALARS_ENTRY_PINS",
                  "LIMITS_SOURCE_PINS", "LIMITS_CURRENT_FILES", "CLOCKEVENT_SOURCE_PINS",
                  "CLOCKEVENT_CURRENT_FILES", "NSECS_SOURCE_PINS", "NSECS_CURRENT_FILES"):
        for name, pin in constant(source, table).items():
            assert expected[name] == pin, (table, name)
    ancestor_path = constant(source, "UNITS_CONTROL_PARENT")
    assert chosen[ancestor_path] == original[controls]
    assert byte_identity(chosen[ancestor_path]) == {
        key:delta["new_fixtures"][0][key] for key in FIELDS}
    launcher_parent_path = constant(source, "UNITS_LAUNCHER_PARENT")
    assert chosen[launcher_parent_path] == original[launcher_path]
    assert byte_identity(chosen[launcher_parent_path]) == {
        key:delta["new_fixtures"][1][key] for key in FIELDS}
    exact = set(next(group["inputs"] for group in selection["groups"]
                     if group["name"] == "nsecs_shared240"))
    exact.update(functional)
    exact.update(active)
    exact.update((ancestor_path, launcher_parent_path))
    assert set(chosen) == exact
    source_path = "src/linux_jiffies64_to_units_hz_v1.hepta"
    abi_path = "compatibility/native-linux-jiffies64-to-units-hz-v1-abi.json"
    abi = json.loads(chosen[abi_path])
    assert abi["source_identity"] == expected[source_path]
    assert abi["source_counts"] == {"functions":5,"blocks":25,"instructions":131}
    assert abi["expected_object"]["metadata_bytes"] == 672
    assert abi["import_count"] == 0 and abi["imports"] == []
    assert len(abi["exports"]) == abi["export_count"] == 2
    for row in abi["exports"]:
        assert (row["parameter_codes"],row["result_code"],row["effect_mask"],
                row["scalar_register_words"],row["metadata_contract"]) == ([1,1,7],1,12,4,1)
    pins = constant(chosen["tools/author_linux_jiffies64_to_units_hz_v1.py"].decode(),"PINS")
    assert len(pins) == 19
    lock = json.loads(chosen["compatibility/native-linux-jiffies64-to-units-hz-v1-linux-source-lock.json"])
    assert len(lock["files"]) == 16
    by_path = {row["path"]:row for row in pins}
    assert len(by_path) == len(pins) == 19
    assert {row["local_path"] for row in lock["files"]} == {
        name for name in by_path if name.startswith("tests/linux_reference/")}
    for row in pins:
        assert expected[row["path"]] == {key:row[key] for key in FIELDS}
    for row in lock["files"]:
        assert row["path"] == row["local_path"]
        assert expected[row["path"]] == {key:row[key] for key in FIELDS}
    return {"parsed_python_files": parse_rows, "whole_inverses": inverses,
            "published_units_adapter_files_whole_unchanged": list(adapter_paths),
            "retained_whole_test_methods": unchanged, "retained_whole_method_count": 123,
            "retained_parent_restoration_methods": changed_methods,
            "retained_parent_restoration_method_count": 3,
            "original114_whole_methods_unchanged": True,
            "retained_adapter28_whole_unchanged": retained_adapter_methods,
            "new_shared_test_methods": sorted(current_new), "new_shared_method_count": 15,
            "independent_units_adapter16_preserved_not_executed": sorted(units_independent),
            "planned_source_control_total": 169,
            "original_units_source24_preserved_not_executed": sorted(units_source),
            "native_unchanged_function_class_count": len(parent_blocks) - 2,
            "native_changed_functions": changed,
            "static_helper_whole_unchanged": True,
            "launcher_make_workflow_complete_inverses": True,
            "launcher_old14_functions13_whole_one_bounded_branch": True,
            "launcher_source_tests":24, "launcher_source_inputs":28,
            "launcher_total_source_pins":171, "launcher_original_lists":7,
            "workflow_original_machine_steps_and_logged_make_whole_unchanged":True,
            "new_component_count": 19, "units_author_pins":19, "units_locked_linux_files":16,
            "declared_input_count":len(chosen), "native_build_closure_measured":False}


def main():
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise SystemExit("Use a fresh python -I -S -B process")
    if sys.flags.optimize or not __debug__:
        raise SystemExit("Assertions must remain enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("selection", "bundle", "delta", "auditor", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("selection-sha256", "bundle-sha256", "delta-sha256", "auditor-sha256", "driver-sha256"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    driver_raw, driver_pin = stable_read(Path(__file__).resolve())
    assert driver_pin["sha256"] == args.driver_sha256
    output = args.output
    assert output.is_absolute() and output.parent.resolve() == output.parent
    assert not output.exists() and not output.is_symlink()
    metadata = {}
    for name in ("selection", "bundle", "delta", "auditor"):
        path = getattr(args, name)
        raw, row = stable_read(path)
        assert row["sha256"] == getattr(args, name + "_sha256")
        metadata[name] = {"path": str(path), "raw": raw, "identity": row}
    selection = json.loads(metadata["selection"]["raw"])
    bundle = json.loads(metadata["bundle"]["raw"])
    delta = json.loads(metadata["delta"]["raw"])
    root = Path(selection["root"])
    assert root.is_absolute() and root.parent.resolve() == root.parent
    assert not root.exists() and not root.is_symlink()
    assert not output.is_relative_to(root) and not root.is_relative_to(output)
    assert selection["source_controls_executed"] is False
    assert selection["planning_inventory_count"] == 260
    for group in selection["groups"]:
        source = Path(group["root"])
        assert source.resolve(strict=True) == source
        assert not root.is_relative_to(source) and not source.is_relative_to(root)
        assert not output.is_relative_to(source) and not source.is_relative_to(output)
    os.umask(0o077)
    output.mkdir(parents=False, mode=0o700)
    report = {"schema": "heptakernel.jiffies64-units-native-source-preparation.v1",
              "status": "STARTED", "root": str(root), "output": str(output),
              "argv": list(sys.argv), "driver": driver_pin,
              "base_commit": selection["base_commit"], "source_commit": selection["source_commit"],
              "input_metadata": {key: {"path": row["path"], **row["identity"]}
                                 for key, row in metadata.items()},
              "started_monotonic": time.monotonic(),
              "actual_new_tests": 0, "actual_hia_compilers": 0, "actual_decoders": 0,
              "actual_gates": 0, "actual_subject_loads": 0, "actual_native_calls": 0,
              "actual_guest_executions": 0,
              "preparation_scope": "Exact byte/mode I/O and AST inspection; no project imports or test execution"}
    emit(output / "initial-report.json", report)
    before_groups, group_bytes = {}, {}
    chosen, original = {}, {}
    try:
        for name, row in metadata.items():
            write_exact(output / "original-inputs" / (name + (".py" if name == "auditor" else ".json")),
                        row["raw"], row["identity"]["mode"])
        write_exact(output / "executed-preparation.py", driver_raw, driver_pin["mode"])
        for group in selection["groups"]:
            name = group["name"]
            rows, raw_files = read_group(group, output / "parent-snapshots" / name)
            before_groups[name], group_bytes[name] = rows, raw_files
            selected = group.get("use_paths", sorted(raw_files))
            assert len(selected) == len(set(selected)) and set(selected) <= set(raw_files)
            for relative, raw in raw_files.items():
                if relative not in selected:
                    continue
                if relative in chosen:
                    assert chosen[relative] == raw
                    assert byte_identity(raw, rows[relative]["mode"]) == next(
                        item["inputs"][relative] for item in selection["groups"]
                        if relative in item["inputs"])
                chosen[relative] = raw
                original.setdefault(relative, raw)
        report["parent_inputs_before"] = before_groups
        expected_rows = {row["path"]: {key: row[key] for key in FIELDS}
                         for row in selection["candidate_rows"]}
        assert len(expected_rows) == 8 and len(bundle["files"]) == 6
        for name, row in bundle["files"].items():
            relative = Path(name)
            assert not relative.is_absolute() and ".." not in relative.parts
            raw = row["content"].encode("utf-8")
            assert byte_identity(raw, row["mode"]) == {key: row[key] for key in FIELDS}
            assert byte_identity(raw, row["mode"]) == expected_rows[name]
            chosen[name] = raw
        for fixture in selection["fixture_sources"]:
            raw = group_bytes[fixture["group"]][fixture["source"]]
            assert byte_identity(raw, expected_rows[fixture["path"]]["mode"]) == expected_rows[fixture["path"]]
            chosen[fixture["path"]] = raw
        expected = selection["expected_inputs"]
        assert set(chosen) == set(expected) and len(chosen) == 260
        for name, raw in chosen.items():
            assert byte_identity(raw, expected[name]["mode"]) == expected[name]
        report["source_inspection"] = inspect_sources(selection, bundle, delta, chosen, original)
        report["stage_plan_exact"] = True
        root.mkdir(parents=False, mode=0o700)
        staged = {}
        for name, raw in sorted(chosen.items()):
            staged[name] = write_exact(root / name, raw, expected[name]["mode"])
        assert staged == expected and regular_inventory(root) == set(expected)
        after_groups = {}
        for group in selection["groups"]:
            rows, raw_files = read_group(group)
            name = group["name"]
            assert rows == before_groups[name] and raw_files == group_bytes[name]
            after_groups[name] = rows
        report["parent_inputs_after"] = after_groups
        report["all_parent_bytes_modes_unchanged"] = after_groups == before_groups
        final, _ = read_group({"root": str(root), "inputs": expected})
        assert final == staged
        report["source_inputs"], report["source_inputs_after"] = staged, final
        report["source_count"] = len(staged)
        report["all_staged_bytes_modes_equal"] = staged == expected == final
        final_metadata = {}
        for name, row in metadata.items():
            raw, pin = stable_read(Path(row["path"]))
            assert raw == row["raw"] and pin == row["identity"]
            final_metadata[name] = pin
        after_driver, after_pin = stable_read(Path(__file__).resolve())
        assert after_driver == driver_raw and after_pin == driver_pin
        report["metadata_after"] = final_metadata
        report["preparation_inputs_bytes_modes_unchanged"] = True
        manifest = {"schema": "heptakernel.jiffies64-units-native-integration-source-inputs.v1",
                    "root": str(root), "source_inputs": staged,
                    "actual_source_control_inventory": len(staged),
                    "full_native_closure_measured": False,
                    "qualification": {"source_controls_executed": False,
                                      "compiler_or_native_execution": False},
                    "base_commit": selection["base_commit"], "source_commit": selection["source_commit"]}
        manifest_path = output / "inputs.json"
        manifest_pin = emit(manifest_path, manifest)
        report["control_input_manifest"] = {"path": str(manifest_path), **manifest_pin}
        report["denied_events"] = DENIED
        assert not DENIED
        report["status"] = "PREPARED"
    except BaseException:
        report["status"] = "FAILED"
        report["error"] = traceback.format_exc()
        report["denied_events"] = DENIED
        write_exact(output / "failure.txt", report["error"].encode(), 0o644)
    report["finished_monotonic"] = time.monotonic()
    emit(output / "report.json", report)
    print(json.dumps({"status": report["status"], "source_count": report.get("source_count", 0),
                      "parent_groups": {key: len(value) for key, value in before_groups.items()},
                      "new_tests": 0, "new_machine_execution": 0,
                      "report": str(output / "report.json")}, sort_keys=True))
    return 0 if report["status"] == "PREPARED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
