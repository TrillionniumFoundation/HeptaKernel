"""Prepare supplied-HZ LP64 jiffies/clock integration by byte I/O and AST inspection only."""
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


def inspect_published_ssa(selection, chosen, original, pins, proof_path):
    """Verify exact current source bytes and complete narrow inverse; never execute source."""
    import re
    proof = json.loads(chosen[proof_path])
    assert len(proof["rows"]) == 10
    assert {row["path"] for row in proof["rows"]} == set(pins)
    selected = {row["path"]:{key:row[key] for key in FIELDS}
                for row in selection["published_ssa_rows"]}
    assert selected == pins
    bindings = []
    for row in proof["rows"]:
        name = row["path"]
        raw = chosen[name]
        assert byte_identity(raw, pins[name]["mode"]) == pins[name] == row["candidate"]
        current = raw.decode("ascii")
        restored = current
        for edit in reversed(row["edits"]):
            position = edit["position"]
            assert restored[position:position+len(edit["new"])] == edit["new"]
            restored = restored[:position] + edit["old"] + restored[position+len(edit["new"]):]
        assert restored.encode("ascii") == original[name]
        assert {key:byte_identity(original[name])[key] for key in ("bytes","sha256","git_blob")} == row["parent"]
        rebuilt = restored
        for edit in row["edits"]:
            position = edit["position"]
            assert rebuilt[position:position+len(edit["old"])] == edit["old"]
            if edit["old"]:
                assert rebuilt.count(edit["old"]) == edit["count"]
            rebuilt = rebuilt[:position] + edit["new"] + rebuilt[position+len(edit["old"]):]
        assert rebuilt == current
        if row["kind"] == "abi":
            old_abi, new_abi = json.loads(original[name]), json.loads(raw)
            old_abi.pop("source_identity")
            new_abi.pop("source_identity")
            assert old_abi == new_abi
        if row["kind"] == "hia":
            names, function = {}, None
            for line in current.splitlines():
                if line.startswith("fn "):
                    function = line[3:].split("(",1)[0]
                    assert function not in names
                    names[function] = []
                elif line.startswith("block "):
                    parameters = line.split("(",1)[1][:-1]
                    names[function].extend(field.split(":")[0] for field in parameters.split(",") if field)
                elif line.startswith("  "):
                    assignment = re.match(r"  ([A-Za-z_][A-Za-z_0-9]*):",line)
                    if assignment:
                        names[function].append(assignment.group(1))
            assert all(len(values) == len(set(values)) for values in names.values())
        bindings.append({"path":name,"kind":row["kind"],"parent":row["parent"],
                         "candidate":pins[name],"whole_forward":True,"whole_inverse":True})
    for path, class_name, count in (
        ("tests/test_linux_jiffies64_to_units_hz_v1.py","Jiffies64ToUnitsHzControls",26),
        ("tests/test_linux_jiffies_to_units_hz_v1.py","JiffiesToUnitsHzControls",28),
    ):
        assert len(whole_methods(chosen[path],{class_name})) == count
    assert {path for path in original if chosen.get(path) != original[path]} == (
        set(pins) | {"tests/linux_time64_native.py","tests/test_linux_time64_native_static.py",
                     "tools/run_linux_ktime_leaf_checks.py","tools/linux_time64_native.mk",
                     ".github/workflows/native-linux-time64-values-v1.yml"})
    return bindings


def inspect_sources(selection, bundle, delta, chosen, original):
    """Inspect the exact shared22 candidate and retained immutable inputs; no project calls."""
    expected = selection["expected_inputs"]
    assert len(expected) == 344 and set(chosen) == set(expected)
    parse_rows = {}
    for name, raw in sorted(chosen.items()):
        if name.endswith(".py"):
            tree = ast.parse(raw, filename=name)
            parse_rows[name] = {
                "top_level_functions": sum(isinstance(node, ast.FunctionDef) for node in tree.body),
                "top_level_classes": sum(isinstance(node, ast.ClassDef) for node in tree.body)}
    inverses = {}
    for row in delta["inverses"]:
        name = row["path"]
        inverses[name] = inverse(chosen[name], original[name], row)
    assert len(inverses) == 5 and delta["adapter_inverses"] == []
    shared_paths = {"tests/linux_time64_native.py", "tests/test_linux_time64_native_static.py",
                    "tools/run_linux_ktime_leaf_checks.py", "tools/linux_time64_native.mk",
                    ".github/workflows/native-linux-time64-values-v1.yml"}
    assert {name for name in original if chosen.get(name) != original[name]} == shared_paths
    classes = {"StaticAdmissionControls", "ThreeLeafIntegrationControls",
               "ClocksourceIntegrationControls", "Cyc2nsIntegrationControls",
               "MultShiftIntegrationControls", "LimitsIntegrationControls",
               "ClockeventIntegrationControls", "NsecsToJiffiesHzIntegrationControls",
               "Jiffies64UnitsIntegrationControls", "JiffiesWordUnitsIntegrationControls",
               "UnitsToJiffiesIntegrationControls"}
    controls = "tests/test_linux_time64_native_static.py"
    source = chosen[controls].decode()
    old_methods = whole_methods(original[controls], classes)
    current_methods = whole_methods(chosen[controls], classes)
    assert set(old_methods) == set(current_methods) and len(old_methods) == 171
    unchanged = sorted(name for name in old_methods if old_methods[name] == current_methods[name])
    changed_methods = sorted(set(old_methods) - set(unchanged))
    assert len(unchanged) == 167 and changed_methods == [
        "UnitsToJiffiesIntegrationControls.test_actual_forward_complete_declared_sources_and_current_cli_ci",
        "UnitsToJiffiesIntegrationControls.test_actual_forward_launcher_whole_inverse_eight_lists_and_ssa_calibration",
        "UnitsToJiffiesIntegrationControls.test_actual_forward_make_matrix_and_each_event_path_contract",
        "UnitsToJiffiesIntegrationControls.test_forward_complete_inverses_and_all_original184_controls",
    ]
    restored_controls = source
    assert len(delta["retained_method_extensions"]) == 4
    for edit in reversed(delta["retained_method_extensions"]):
        assert restored_controls.count(edit["new"]) == 1
        restored_controls = restored_controls.replace(edit["new"], edit["old"], 1)
    assert whole_methods(restored_controls.encode(), classes) == old_methods
    earlier = classes - {"UnitsToJiffiesIntegrationControls"}
    assert whole_methods(original[controls], earlier) == whole_methods(chosen[controls], earlier)
    assert len(whole_methods(chosen[controls], earlier)) == 156
    current_new = whole_methods(chosen[controls], {"JiffiesClockIntegrationControls"})
    assert len(current_new) == 15
    control_tree = ast.parse(source)
    main_nodes = [node for node in control_tree.body
                  if isinstance(node, ast.FunctionDef) and node.name == "main"]
    assert len(main_nodes) == 1
    main_text = ast.get_source_segment(source, main_nodes[0])
    writer = 'static.write_json(OUTPUT / "report.json", report)'
    assert main_text.count(writer) == 1
    assert main_text.rindex("report.update({") < main_text.index(writer) < main_text.index("print(json.dumps")
    assert main_text.count("suite.countTestCases() == 214") == 1
    assert main_text.count("loadTestsFromTestCase(JiffiesClockIntegrationControls)") == 1
    assert "import test_linux_jiffies_clock_hz" not in main_text
    retained_adapter_methods = {}
    for name, class_name in (
        ("tests/test_linux_clocksource_cyc2ns_native_cases.py", "ClocksourceCyc2nsNativeAdapterTests"),
        ("tests/test_linux_clock_mult_shift_native_cases.py", "ClockMultShiftNativeAdapterTests"),
    ):
        assert chosen[name] == original[name]
        methods = whole_methods(chosen[name], {class_name})
        assert len(methods) == 14
        retained_adapter_methods[name] = sorted(methods)
    clock_group = next(group for group in selection["groups"] if group["name"] == "clock_adapter53")
    assert len(clock_group["inputs"]) == 53 and len(clock_group["use_paths"]) == 51
    assert set(clock_group["inputs"]) - set(clock_group["use_paths"]) == {
        "docs/native-linux-jiffies-clock-hz-native-adapter.md",
        "docs/native-linux-jiffies-clock-hz-v1.md"}
    functional = {name: clock_group["inputs"][name] for name in clock_group["use_paths"]}
    assert constant(source, "CLOCK_HZ_SOURCE_PINS") == functional
    assert all(chosen[name] == original[name] for name in functional)
    adapter_path = "tests/test_linux_jiffies_clock_hz_native_cases.py"
    clock_independent = whole_methods(chosen[adapter_path], {"JiffiesClockNativeCasesControls"})
    assert len(clock_independent) == 16
    source_path = "tests/test_linux_jiffies_clock_hz_v1.py"
    clock_source = whole_methods(chosen[source_path], {"JiffiesClockSourceControls"})
    assert len(clock_source) == 26
    helper = "tests/linux_time64_native_static.py"
    assert chosen[helper] == original[helper]
    assert byte_identity(chosen[helper], expected[helper]["mode"]) == delta["static_helper_unchanged"]
    assert byte_identity(chosen[helper])["git_blob"] == "8ee2dcae191015a71a8301a4559e853da09a16a6"
    native = chosen["tests/linux_time64_native.py"].decode()
    old_native = original["tests/linux_time64_native.py"].decode()
    old_components = constant(old_native, "COMPONENTS")
    assert len(old_components) == 21
    assert constant(native, "COMPONENTS") == old_components | {
        "jiffies_clock_hz": "linux_jiffies_clock_hz_v1"}
    assert constant(native, "CORPUS_MODULES") == constant(old_native, "CORPUS_MODULES") | {
        "jiffies_clock_hz": ("linux_jiffies_clock_hz_native_cases",
                             "linux_jiffies_clock_hz_native_cases")}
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
    old_config, new_config = constant(before_launcher, "COMPONENTS"), constant(after_launcher, "COMPONENTS")
    assert len(old_config) == 13 and set(new_config) - set(old_config) == {"jiffies_clock_hz"}
    assert {name: new_config[name] for name in old_config} == old_config
    entry = new_config["jiffies_clock_hz"]
    assert entry["tests"] == [
        ["tests/test_linux_jiffies_clock_hz_v1.py", "JiffiesClockSourceControls", 26]]
    assert (entry["expected_tests"], entry["expected_vectors"]) == (26, 53892)
    assert entry["evidence_env"] is None and entry["evidence_kind"] == "jiffies_clock_globals"
    assert entry["source_commit"] == "3c7ac1990802abe9cb454a1453e825d578123b0b"
    entry_pins = constant(source, "CLOCK_HZ_ENTRY_PINS")
    assert len(entry_pins) == 45 and entry["input_paths"] == sorted(entry_pins)
    assert all(expected[name] == pin for name, pin in entry_pins.items())
    old_pin_table = constant(before_launcher, "SOURCE_PIN_TABLE")
    new_pin_table = constant(after_launcher, "SOURCE_PIN_TABLE")
    assert new_pin_table == old_pin_table | entry_pins
    assert (len(old_pin_table), len(new_pin_table)) == (201, 229)
    assert sum(row["expected_tests"] for row in new_config.values()) == 292
    assert sum(row["expected_vectors"] for row in new_config.values()) == 261986
    before_functions = {node.name: ast.get_source_segment(before_launcher, node)
                        for node in ast.parse(before_launcher).body if isinstance(node, ast.FunctionDef)}
    after_functions = {node.name: ast.get_source_segment(after_launcher, node)
                       for node in ast.parse(after_launcher).body if isinstance(node, ast.FunctionDef)}
    assert set(after_functions) - set(before_functions) == {"jiffies_clock_evidence"}
    assert all(before_functions[name] == after_functions[name] for name in before_functions
               if name != "run_controls")
    branch = ('        elif config["evidence_kind"] == "jiffies_clock_globals":\n'
              '            vectors, evidence, interpreter_counters = jiffies_clock_evidence(\n'
              '                namespaces, config, sys.modules.get(config["text_module"]))\n')
    assert after_functions["run_controls"].count(branch) == 1
    assert after_functions["run_controls"].replace(branch, "", 1) == before_functions["run_controls"]
    make_path = "tools/linux_time64_native.mk"
    old_make, new_make = original[make_path].decode(), chosen[make_path].decode()
    assert new_make[new_make.index("build-linux-time64-native:\n"):] == old_make[old_make.index("build-linux-time64-native:\n"):]
    workflow_path = ".github/workflows/native-linux-time64-values-v1.yml"
    old_workflow, new_workflow = original[workflow_path].decode(), chosen[workflow_path].decode()
    assert new_workflow[new_workflow.index("\npermissions:\n"):].replace(
        ", jiffies_clock_hz]", "]", 1) == old_workflow[old_workflow.index("\npermissions:\n"):]
    additions = constant(source, "CLOCK_HZ_WORKFLOW_PATH_ADDITIONS")
    assert len(additions) == len(set(additions)) == 10
    workflow_counts = {}
    for event in ("push", "pull_request"):
        event_rows = []
        for text in (old_workflow, new_workflow):
            start = text.index("  " + event + ":\n")
            end = text.index("  pull_request:\n", start) if event == "push" else text.index("\npermissions:\n", start)
            segment = text[start:end]
            active, rows = False, []
            for line in segment.splitlines():
                if line == "    paths:":
                    active = True
                elif active:
                    assert line.startswith("      - '") and line.endswith("'")
                    rows.append(line[9:-1])
            assert rows and len(rows) == len(set(rows))
            event_rows.append(rows)
        before, after = event_rows
        assert set(before).isdisjoint(additions)
        assert [name for name in after if name not in additions] == before
        assert [name for name in after if name not in set(before)] == additions
        workflow_counts[event] = {"before": len(before), "after": len(after)}
    assert workflow_counts == {"push": {"before":144,"after":154},
                               "pull_request": {"before":138,"after":148}}
    active = constant(source, "CLOCK_HZ_CURRENT_FILES")
    assert set(active) == {"tests/linux_time64_native.py", "tools/run_linux_ktime_leaf_checks.py",
                          "tools/linux_time64_native.mk", ".github/workflows/native-linux-time64-values-v1.yml",
                          "docs/native-linux-jiffies-clock-hz-native-integration.md"}
    assert all(expected[name] == pin for name, pin in active.items())
    ancestor_path = constant(source, "CLOCK_HZ_CONTROL_PARENT")
    assert chosen[ancestor_path] == original[controls]
    assert byte_identity(chosen[ancestor_path]) == {
        key: delta["new_fixtures"][0][key] for key in FIELDS}
    launcher_parent_path = constant(source, "CLOCK_HZ_LAUNCHER_PARENT")
    assert chosen[launcher_parent_path] == original[launcher_path]
    assert byte_identity(chosen[launcher_parent_path]) == {
        key: delta["new_fixtures"][1][key] for key in FIELDS}
    exact = set(next(group["inputs"] for group in selection["groups"]
                     if group["name"] == "forward_shared307"))
    exact.update(functional)
    exact.update(active)
    exact.update((ancestor_path, launcher_parent_path))
    assert set(chosen) == exact
    hia_path = "src/linux_jiffies_clock_hz_v1.hepta"
    abi_path = "compatibility/native-linux-jiffies-clock-hz-v1-abi.json"
    abi = json.loads(chosen[abi_path])
    assert abi["source_identity"] == expected[hia_path]
    assert abi["source_counts"] == {"functions":6,"blocks":35,"instructions":253}
    assert abi["expected_object"]["metadata_bytes"] == 32 + 320 * 4 == 1312
    assert abi["import_count"] == 0 and abi["imports"] == []
    assert len(abi["exports"]) == abi["export_count"] == 4
    assert [row["name"] for row in abi["exports"]] == list(constant(source, "CLOCK_HZ_EXPORTS"))
    assert [row["output_bytes"] for row in abi["exports"]] == [16,8,8,8]
    assert abi["default_runtime_integrated"] is False and abi["full_linux_acceptance"] == "HOLD"
    for row in abi["exports"]:
        assert (row["parameter_codes"], row["result_code"], row["effect_mask"],
                row["scalar_register_words"], row["metadata_contract"]) == ([1,1,7],1,12,4,1)
    pins = constant(chosen["tools/author_linux_jiffies_clock_hz_v1.py"].decode(), "PINS")
    assert len(pins) == 34
    lock_name = "compatibility/native-linux-jiffies-clock-hz-v1-linux-source-lock.json"
    lock = json.loads(chosen[lock_name])
    assert len(lock["files"]) == 29
    by_path = {row["path"]: row for row in pins}
    assert len(by_path) == len(pins)
    assert {row["local_path"] for row in lock["files"]} == {
        name for name in by_path if name.startswith("tests/linux_reference/")}
    for row in pins:
        assert expected[row["path"]] == {key: row[key] for key in FIELDS}
    for row in lock["files"]:
        assert expected[row["local_path"]] == {key: row[key] for key in FIELDS}
    gnu = abi["implementation_reference"]
    assert gnu["local_path"] == "tests/compiler_reference/gcc_14_2_locked/gcc/doc/implement-c.texi"
    assert expected[gnu["local_path"]] == {key: gnu[key] for key in FIELDS}
    assert abi["linux_reference"] == {"commit": lock["commit"], "lock": lock_name}
    return {"parsed_python_files": parse_rows, "whole_inverses": inverses,
            "published_clock_functional_files_whole_unchanged": sorted(functional),
            "retained_whole_test_methods": unchanged, "retained_whole_method_count": 167,
            "retained_changed_methods": changed_methods, "retained_changed_method_count": 4,
            "retained_parent_restoration_method_count": 4,
            "retained_exact_abi_identity_method_count": 0,
            "original156_whole_methods_unchanged": True,
            "retained_adapter28_whole_unchanged": retained_adapter_methods,
            "new_shared_test_methods": sorted(current_new), "new_shared_method_count": 15,
            "independent_clock_adapter16_preserved_not_executed": sorted(clock_independent),
            "planned_source_control_total": 214,
            "original_clock_source26_preserved_not_executed": sorted(clock_source),
            "native_unchanged_function_class_count": 37, "native_changed_functions": changed,
            "static_helper_whole_unchanged": True,
            "launcher_make_workflow_complete_inverses": True,
            "launcher_old_functions_whole_except_single_bounded_branch": True,
            "launcher_source_tests": 26, "launcher_source_inputs": 45,
            "launcher_total_source_pins": 229, "launcher_original_lists": 8,
            "launcher_expected_total_tests_configuration_only": 292,
            "launcher_expected_total_vectors_configuration_only": 261986,
            "workflow_original_machine_steps_and_logged_make_whole_unchanged": True,
            "workflow_per_event_counts": workflow_counts,
            "new_component_count": 22, "clock_author_pins": 34,
            "clock_locked_linux_files": 29, "clock_gnu_integer_document": gnu["local_path"],
            "declared_input_count": len(chosen), "native_build_closure_measured": False}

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
    assert selection["planning_inventory_count"] == 344
    for group in selection["groups"]:
        source = Path(group["root"])
        assert source.resolve(strict=True) == source
        assert not root.is_relative_to(source) and not source.is_relative_to(root)
        assert not output.is_relative_to(source) and not source.is_relative_to(output)
    os.umask(0o077)
    output.mkdir(parents=False, mode=0o700)
    report = {"schema": "heptakernel.jiffies-clock-hz-native-source-preparation.v1",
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
        assert len(selection["new_candidate_rows"]) == 8
        assert set(expected_rows) == {row["path"] for row in selection["new_candidate_rows"]}
        assert set(expected_rows) == set(bundle["files"]) | {
            row["path"] for row in selection["fixture_sources"]}
        assert len(selection["fixture_sources"]) == 2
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
        assert set(chosen) == set(expected) and len(chosen) == 344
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
        manifest = {"schema": "heptakernel.jiffies-clock-hz-native-integration-source-inputs.v1",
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
