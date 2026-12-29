#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain exact runtime102 follow-up bytes; the archive reader executes no payload."""
from __future__ import annotations
import argparse, gzip, hashlib, io, json, stat, sys, tarfile
from pathlib import Path, PurePosixPath
assert __debug__ and not sys.flags.optimize
SCHEMA = "heptakernel.import-cache-runtime102-evidence.v1"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def digest(path):
    value, size = hashlib.sha256(), 0
    with Path(path).open("rb") as stream:
        while block := stream.read(1024 * 1024):
            value.update(block)
            size += len(block)
    return dict(bytes=size, sha256=value.hexdigest())

def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()

def write(path, raw):
    with Path(path).open("xb") as stream:
        stream.write(raw)

def pack(args):
    followup, output = args.followup.resolve(), args.output.resolve()
    assert followup.is_dir() and not output.exists()
    assert not output.is_relative_to(followup)
    task = followup.parent
    baseline = args.baseline_report.resolve()
    old = json.loads(baseline.read_bytes())
    new = json.loads((followup / "build-r2/report.json").read_bytes())
    run = json.loads((followup / "final-report.json").read_bytes())
    assert run["status"] == "PASS" and old["status"] == new["status"] == "BUILT"
    assert old["native_linked_object_count"] == new["native_linked_object_count"] == 102
    assert run["original_full_102_builder_gate_passed"] and run["separate_original_102_verify_only_passed"]
    first_manifest = args.first_manifest.resolve()
    prerequisite = json.loads(first_manifest.read_bytes())
    assert prerequisite["status"] == "RETAINED"
    files = {}
    def add(name, path):
        name = PurePosixPath(name).as_posix()
        assert name not in files and not name.startswith("/") and ".." not in PurePosixPath(name).parts
        path = Path(path).absolute()
        assert path.is_file() and not path.is_symlink(), str(path)
        files[name] = path
    def tree(prefix, root):
        root = Path(root)
        assert root.is_dir()
        for path in sorted(root.rglob("*")):
            assert not path.is_symlink(), str(path)
            if path.is_file():
                add(PurePosixPath(prefix) / path.relative_to(root).as_posix(), path)
    tree("followup", followup)
    add("baseline/report.json", baseline)
    tree("baseline/inputs", Path(old["output"]) / "inputs")
    add("baseline/component-report.json", old["component_report"]["path"])
    add("baseline/component-replay.json", old["component_saved_replay"]["path"])
    add("qualification101/original-report.json", old["baseline_report"]["path"])
    add("qualification101/rebuilt-report.json", new["baseline_report"]["path"])
    add("qualification101/manifest.json", first_manifest)
    add("qualification101/saved-replay.json", first_manifest.parent / "saved-replay.json")
    add("qualification101/build-report.json", first_manifest.parent / "build-report.json")
    add("qualification101/byte-comparison.json", first_manifest.parent / "byte-comparison.json")
    add("provenance/patch.json", task / "import-closure-patch.json")
    add("provenance/prior-publication-manifest.json", task / "publication-manifest.json")
    objects = []
    for index, (before, after) in enumerate(zip(old["inventory_extension"]["object_paths"],
            new["inventory_extension"]["object_paths"], strict=True)):
        names = dict(index=index, before=f"baseline/objects/{index:03}.o", after=f"rebuilt/objects/{index:03}.o")
        add(names["before"], before); add(names["after"], after)
        objects.append(names)
    images = {}
    for key in ("linked", "image"):
        names = dict(before=f"baseline/images/{key}.elf", after=f"rebuilt/images/{key}.elf")
        add(names["before"], old["executable"][key]["path"])
        add(names["after"], new["executable"][key]["path"])
        images[key] = names
    records, blobs = {}, {}
    for name, path in sorted(files.items()):
        row = dict(**digest(path), original_path=str(path), mode=stat.S_IMODE(path.stat().st_mode))
        records[name] = row
        blobs.setdefault(row["sha256"], dict(path=path, bytes=row["bytes"]))
        assert blobs[row["sha256"]]["bytes"] == row["bytes"]
    inputs = dict(original102="baseline/report.json", rebuilt102="followup/build-r2/report.json",
        run="followup/final-report.json", comparison="followup/runtime102-byte-comparison.json",
        component="followup/config-native-r1/report.json", component_replay="followup/config-replay-r1.json",
        failed_attempt="followup/attempt.json", failed_report="followup/build-r1/report.json",
        audit_initial="followup/audit.json", audit_corrected="followup/audit-r2.json",
        original101="qualification101/original-report.json", rebuilt101="qualification101/rebuilt-report.json",
        first_manifest="qualification101/manifest.json", patch="provenance/patch.json")
    required = set(inputs.values())
    for row in objects:
        required.update((row["before"], row["after"]))
    for row in images.values():
        required.update(row.values())
    required.add("followup/config-native-r1/calls.jsonl.gz")
    patch = json.loads((task / "import-closure-patch.json").read_bytes())
    for row in patch["files"]:
        required.update(("baseline/inputs/" + row["path"], "followup/build-r2/inputs/" + row["path"]))
    required.add("followup/build-r2/inputs/tools/hia_python_imports.py")
    index = dict(schema=SCHEMA, records=records, required_payloads=sorted(required),
        report_inputs=inputs, object_pairs=objects, image_pairs=images,
        source_roots=dict(before="baseline/inputs/", after="followup/build-r2/inputs/"),
        scope=dict(followup="Every regular file in the completed follow-up directory, including failed R1, both audits, all fresh component graphs/traces and all successful R2 original builder outputs.",
            baseline102="Complete original report, all frozen source inputs, all 102 complete object files and both complete ELF files.",
            prerequisite101="Complete original and rebuilt top reports plus prior evidence manifests; the prior separately retained archive contains full runtime101 build outputs.",
            external_qualification="Original complete proof CLIs retain their absolute path contracts and require the earlier runtime101 evidence and all 13 qualified compiler profiles at recorded paths."),
        prerequisite101_archive=prerequisite["archive"],
        original_reports_or_input_bytes_rewritten=False,
        guest_executions=0, privileged_executions=0)
    index_raw = encoded(index)
    output.mkdir(parents=True)
    archive = output / "evidence.tar.xz"
    with tarfile.open(archive, "w:xz", preset=6, format=tarfile.PAX_FORMAT) as tape:
        def item(name, raw):
            member = tarfile.TarInfo(name)
            member.size, member.mode, member.mtime = len(raw), 0o644, 0
            tape.addfile(member, io.BytesIO(raw))
        item("index.json", index_raw)
        for key, row in sorted(blobs.items()):
            raw = row["path"].read_bytes()
            assert len(raw) == row["bytes"] and sha(raw) == key
            item("blobs/" + key, raw)
    for name, path in files.items():
        assert digest(path) == {key:records[name][key] for key in ("bytes", "sha256")}, name
    manifest = dict(schema=SCHEMA, status="RETAINED", archive=dict(path=archive.name, **digest(archive)),
        index=dict(bytes=len(index_raw), sha256=sha(index_raw)), records=len(records),
        original_file_bytes=sum(row["bytes"] for row in records.values()),
        unique_content_blobs=len(blobs), unique_content_bytes=sum(row["bytes"] for row in blobs.values()),
        lossless_content_addressing=True, original_reports_unmodified=True,
        original_input_bytes_unmodified=True, prerequisite101_archive=prerequisite["archive"],
        guest_executions=0, privileged_executions=0, full_linux_acceptance="HOLD")
    write(output / "manifest.json", encoded(manifest))
    print(json.dumps(manifest, sort_keys=True))

def inspect_trace(raw, report):
    """Count/decode all retained roots and bind compact rows; do not rerun the oracle."""
    native, controls, compared = [], [], 0
    with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as stream:
        for line in stream:
            row = json.loads(line)
            before, after = ([bytes.fromhex(value) for value in row[key]] for key in ("before_hex", "after_hex"))
            assert len(before) == len(after) == len(row["guards"]) == 3
            assert [len(value) for value in before] == [len(value) for value in after]
            assert row["result"]["signal"] is None and row["result"]["exit"] == 0
            compact = {key:value for key,value in row.items() if key not in ("before_hex", "after_hex")}
            if row["graph"] == "production":
                assert row["status"] == "PASS"
                native.append(compact)
            else:
                assert row["status"] == "DETECTED_DIFFERENCE"
                controls.append(compact)
            compared += sum(map(len, before)) + sum(map(len, after))
    assert native == report["native_cases"] and controls == report["incorrect_controls"]
    assert (len(native), len(controls), compared) == (246, 7, 31590624)
    return dict(production_records=len(native), incorrect_variant_records=len(controls),
        complete_before_after_bytes=compared, configuration_oracle_reexecuted=False)

def verify(args):
    manifest = json.loads(args.manifest.read_bytes())
    assert manifest["schema"] == SCHEMA and manifest["status"] == "RETAINED"
    assert digest(args.archive) == {key:manifest["archive"][key] for key in ("bytes", "sha256")}
    selected, seen = {}, set()
    with tarfile.open(args.archive, "r|xz") as tape:
        member = tape.next()
        assert member and member.name == "index.json" and member.isfile()
        raw = tape.extractfile(member).read()
        assert len(raw) == manifest["index"]["bytes"] and sha(raw) == manifest["index"]["sha256"]
        index = json.loads(raw)
        assert index["schema"] == SCHEMA and len(index["records"]) == manifest["records"]
        expected = {}
        for name, row in index["records"].items():
            assert not name.startswith("/") and ".." not in PurePosixPath(name).parts
            assert isinstance(row["mode"], int) and 0 <= row["mode"] <= 0o7777
            key = row["sha256"]
            assert len(key) == 64 and set(key) <= set("0123456789abcdef")
            if key in expected:
                assert expected[key] == row["bytes"]
            expected[key] = row["bytes"]
        wanted = {index["records"][name]["sha256"] for name in index["required_payloads"]}
        while (member := tape.next()) is not None:
            assert member.isfile() and member.name.startswith("blobs/")
            key = member.name[6:]
            assert key in expected and key not in seen and member.size == expected[key]
            raw = tape.extractfile(member).read()
            assert len(raw) == member.size and sha(raw) == key
            seen.add(key)
            if key in wanted:
                selected[key] = raw
        assert seen == set(expected) and wanted <= set(selected)
    assert len(seen) == manifest["unique_content_blobs"]
    assert sum(expected.values()) == manifest["unique_content_bytes"]
    assert sum(row["bytes"] for row in index["records"].values()) == manifest["original_file_bytes"]
    def payload(name):
        return selected[index["records"][name]["sha256"]]
    def identity(name):
        row = index["records"][name]
        return dict(path=row["original_path"], bytes=row["bytes"], sha256=row["sha256"])
    def require_bound(identity_row, name):
        assert identity(name) == identity_row
    reports = {key:json.loads(payload(name)) for key,name in index["report_inputs"].items()}
    old, new, run, comparison = (reports[key] for key in ("original102", "rebuilt102", "run", "comparison"))
    component, replay, patch = (reports[key] for key in ("component", "component_replay", "patch"))
    assert old["status"] == new["status"] == "BUILT"
    assert run["status"] == component["status"] == replay["status"] == patch["status"] == "PASS"
    assert old["native_linked_object_count"] == new["native_linked_object_count"] == 102
    assert not new["runtime_qualified"] and not new["default_runtime_installed"]
    assert new["hia_compiler_invocations"] == new["new_native_calls"] == new["guest_executions"] == 0
    assert run["original_full_102_builder_gate_passed"] and run["separate_original_102_verify_only_passed"]
    assert [row["label"] for row in run["steps"]] == ["build-r2", "verify-r2"]
    assert [row["returncode"] for row in run["steps"]] == [0, 0]
    assert not run["original_builder_modified"] and not run["original_static_gates_modified"]
    assert not run["old_reports_or_inputs_rewritten"] and not run["prior_21_file_package_rewritten"]
    require_bound(new["baseline_report"], index["report_inputs"]["rebuilt101"])
    require_bound(new["component_report"], index["report_inputs"]["component"])
    require_bound(new["component_saved_replay"], index["report_inputs"]["component_replay"])
    require_bound(run["runtime102_report"], index["report_inputs"]["rebuilt102"])
    require_bound(run["byte_comparison"], index["report_inputs"]["comparison"])
    require_bound(replay["source_report"], index["report_inputs"]["component"])
    assert comparison["all_complete_objects_equal"] and comparison["all_complete_images_equal"]
    assert comparison["all_object_text_equal"] and comparison["all_image_load_segments_equal"]
    assert len(index["object_pairs"]) == len(comparison["objects"]) == 102
    assert [row["index"] for row in index["object_pairs"]] == list(range(102))
    for row in index["object_pairs"]:
        a, b = payload(row["before"]), payload(row["after"])
        assert a == b
        i = row["index"]
        for side, report, raw in (("before", old, a), ("after", new, b)):
            assert sha(raw) == report["inventory_extension"]["object_sha256"][i]
            assert identity(row[side])["path"] == report["inventory_extension"]["object_paths"][i]
            assert comparison["objects"][i][side] == identity(row[side])
        assert comparison["objects"][i]["index"] == i and comparison["objects"][i]["complete_bytes_equal"]
    for key,row in index["image_pairs"].items():
        assert payload(row["before"]) == payload(row["after"])
        for side, report in (("before", old), ("after", new)):
            assert identity(row[side]) == report["executable"][key] == comparison["images"][key][side]
    before, after = old["source_inputs"], new["source_inputs"]
    assert len(before) == 571 and len(after) == 572
    assert set(after) - set(before) == {"tools/hia_python_imports.py"} and not set(before)-set(after)
    changed = sorted(name for name in before if before[name]["sha256"] != after[name]["sha256"])
    assert changed == sorted(row["path"] for row in patch["files"]) == comparison["changed_sources"]
    for side, report in (("before", old), ("after", new)):
        for name,row in report["source_inputs"].items():
            retained = index["records"][index["source_roots"][side]+name]
            assert retained["bytes"] == row["bytes"] and retained["sha256"] == row["sha256"]
    for row in patch["files"]:
        a, b = payload(index["source_roots"]["before"]+row["path"]), payload(index["source_roots"]["after"]+row["path"])
        assert sha(a) == row["before_sha256"] and sha(b) == row["after_sha256"]
    assert (component["native_calls"], component["incorrect_calls"]) == (246, 7)
    assert (component["compiler_invocations"], component["prelink_invocations"]) == (16, 8)
    assert not component["source_only"] and not component["actual_pointer_identity_qualified"]
    assert (replay["saved_native_calls"], replay["saved_incorrect_calls"], replay["complete_before_after_bytes_checked"]) == (246, 7, 31590624)
    assert replay["new_native_calls"] == replay["new_compiler_invocations"] == replay["new_guest_executions"] == 0
    for name,row in component["artifacts"].items():
        assert identity("followup/config-native-r1/"+name) == row
    for name,row in component["source_inputs"].items():
        retained = index["records"]["followup/config-native-r1/inputs/"+name]
        assert retained["bytes"] == row["bytes"] and retained["sha256"] == row["sha256"]
    require_bound(component["calls"], "followup/config-native-r1/calls.jsonl.gz")
    trace = inspect_trace(payload("followup/config-native-r1/calls.jsonl.gz"), component)
    assert reports["failed_report"]["status"] == "FAIL"
    failed = reports["failed_attempt"]
    assert failed["status"] == "ORIGINAL_CLI_REJECTED" and failed["original_cli_exit_code"] == 1
    assert failed["configuration_binding_rejected"] and failed["inputs_unchanged"]
    assert not failed["existing_gates_modified"] and not failed["old_report_identities_rewritten"]
    assert not any(failed["images_present"].values())
    require_bound(failed["builder_report"], index["report_inputs"]["failed_report"])
    require_bound(failed["source_audit"], index["report_inputs"]["audit_corrected"])
    corrected = reports["audit_corrected"]["correction"]
    assert corrected["field"] == "latest_shared_verifier.in_baseline101"
    assert corrected["prior_value"] is True and corrected["verified_value"] is False
    assert reports["audit_initial"]["latest_shared_verifier"]["in_baseline101"] is True
    require_bound(corrected["supersedes"], index["report_inputs"]["audit_initial"])
    shared = "tests/hia_primitives_native.py"
    membership = {name:shared in report["source_inputs"] for name,report in
        (("original101",reports["original101"]),("rebuilt101",reports["rebuilt101"]),
         ("original102",old),("rebuilt102",new),("component",component))}
    assert not any(membership.values())
    assert reports["first_manifest"]["archive"] == index["prerequisite101_archive"] == manifest["prerequisite101_archive"]
    result = dict(schema="heptakernel.import-cache-runtime102-saved-byte-replay.v1", status="PASS",
        archive=digest(args.archive), manifest=digest(args.manifest),
        verified_original_files=len(index["records"]), verified_original_file_bytes=manifest["original_file_bytes"],
        verified_unique_blobs=len(seen), complete_objects_identical=102, complete_ELF_files_identical=2,
        baseline_source_count=len(before), rebuilt_source_count=len(after),
        changed_source_members=changed, added_source_members=["tools/hia_python_imports.py"],
        recorded_original_build_and_separate_verify_exit_codes=[0,0],
        retained_configuration_trace=trace,
        recorded_component_native_calls=246, recorded_incorrect_variant_native_calls=7,
        recorded_component_saved_replay_calls=253,
        saved_reader_new_native_calls=0, saved_reader_compiler_invocations=0,
        original_static_gate_reexecuted_by_archive_reader=False,
        original_configuration_oracle_reexecuted_by_archive_reader=False,
        shared_primitive_verifier_membership=membership,
        guest_executions=0, privileged_executions=0, runtime_qualified=False,
        default_runtime_installed=False, full_linux_acceptance="HOLD")
    write(args.output, encoded(result))
    print(json.dumps(result, sort_keys=True))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("pack")
    for name in ("followup","baseline-report","first-manifest","output"):
        p.add_argument("--"+name,type=Path,required=True)
    p = commands.add_parser("verify")
    for name in ("archive","manifest","output"):
        p.add_argument("--"+name,type=Path,required=True)
    args = parser.parse_args()
    (pack if args.command == "pack" else verify)(args)

if __name__ == "__main__":
    main()
