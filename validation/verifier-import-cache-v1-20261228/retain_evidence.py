#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Losslessly retain import-cache evidence; saved verification executes no payload."""
from __future__ import annotations
from pathlib import Path, PurePosixPath
import argparse, hashlib, io, json, os, stat, tarfile
assert __debug__
SCHEMA = "heptakernel.import-cache-evidence.v1"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def digest(path):
    value = hashlib.sha256()
    size = 0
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
    repo, task, output = args.repo.resolve(), args.task.resolve(), args.output.resolve()
    assert not output.exists()
    baseline_path = args.baseline_report.resolve()
    old = json.loads(baseline_path.read_bytes())
    current = task / "full-build-r2"
    rebuilt_path = current / "runtime/report.json"
    new = json.loads(rebuilt_path.read_bytes())
    run = json.loads((current / "report.json").read_bytes())
    tests = json.loads((task / "tests-r1.json").read_bytes())
    assert run["status"] == tests["status"] == "PASS"
    assert run["original_full_builder_gates_passed"] and run["separate_original_verify_only_passed"]
    assert old["status"] == new["status"] == "BUILT"
    assert old["native_linked_object_count"] == new["native_linked_object_count"] == 101
    files = {}
    def add(name, path):
        name = str(PurePosixPath(name))
        assert name not in files and not name.startswith("/") and ".." not in PurePosixPath(name).parts
        path = Path(path).absolute()
        assert path.is_file() and not path.is_symlink(), str(path)
        files[name] = path
    def tree(prefix, root):
        assert root.is_dir()
        for path in sorted(root.rglob("*")):
            assert not path.is_symlink(), str(path)
            if path.is_file():
                add(str(PurePosixPath(prefix) / path.relative_to(root).as_posix()), path)
    tree("rebuilt", current)
    tree("failed-build-r1", task / "full-build-r1")
    tree("before-source", task / "before-source")
    tree("acquisition", task / "acquisition")
    add("baseline/report.json", baseline_path)
    old_root = Path(old["output"]).resolve()
    tree("baseline/inputs", old_root / "inputs")
    for path in [*old["native"]["object_paths"], old["executable"]["linked"]["path"],
                 old["executable"]["image"]["path"]]:
        path = Path(path).resolve()
        name = "baseline/" + path.relative_to(old_root).as_posix()
        if name not in files:
            add(name, path)
    for name in ("tests-r1.json", "import-closure-patch.json", "checkout-source-restoration-r1.json"):
        add("campaign/" + name, task / name)
    for relative in ("tools/hia_python_imports.py", "tests/test_hia_python_imports.py",
                     "validation/verifier-import-cache-v1-20261228/run_full_build.py",
                     "validation/verifier-import-cache-v1-20261228/retain_evidence.py"):
        add("source/" + relative, repo / relative)
    records, blobs = {}, {}
    for name, path in sorted(files.items()):
        row = digest(path)
        row.update(original_path=str(path), mode=stat.S_IMODE(path.stat().st_mode))
        records[name] = row
        blobs.setdefault(row["sha256"], dict(path=path, bytes=row["bytes"]))
        assert blobs[row["sha256"]]["bytes"] == row["bytes"]
    inputs = dict(baseline="baseline/report.json", rebuilt="rebuilt/runtime/report.json",
                  build="rebuilt/report.json", comparison="rebuilt/comparison.json",
                  tests="campaign/tests-r1.json", patch="campaign/import-closure-patch.json")
    required = set(inputs.values())
    object_names = []
    for index, (a, b) in enumerate(zip(old["native"]["object_paths"], new["native"]["object_paths"], strict=True)):
        pair = dict(index=index, before="baseline/" + Path(a).relative_to(old_root).as_posix(),
                    after="rebuilt/" + Path(b).relative_to(current).as_posix())
        required.update((pair["before"], pair["after"]))
        object_names.append(pair)
    image_names = {}
    for key in ("linked", "image"):
        pair = dict(before="baseline/" + Path(old["executable"][key]["path"]).relative_to(old_root).as_posix(),
                    after="rebuilt/" + Path(new["executable"][key]["path"]).relative_to(current).as_posix())
        required.update(pair.values())
        image_names[key] = pair
    patch = json.loads((task / "import-closure-patch.json").read_bytes())
    for row in patch["files"]:
        required.update(("baseline/inputs/" + row["path"], "rebuilt/runtime/inputs/" + row["path"]))
    required.update("source/" + name for name in ("tools/hia_python_imports.py", "tests/test_hia_python_imports.py"))
    index = dict(schema=SCHEMA, records=records, required_payloads=sorted(required),
        report_inputs=inputs, object_pairs=object_names, image_pairs=image_names,
        source_roots=dict(before="baseline/inputs/", after="rebuilt/runtime/inputs/"),
        fresh_build_outputs="Every regular file beneath full-build-r2, including original nested reports, sources, outputs and logs; no filtering.",
        baseline_scope="Complete top-level original report, all 555 frozen source inputs, all 101 original objects and both original ELF files. Older intermediate build directories are outside this comparison archive.",
        external_requirement="The original complete static proof CLI also requires the separately retained 13 qualified compiler profiles at their recorded paths.",
        original_report_bytes_rewritten=False, original_input_bytes_rewritten=False,
        guest_executions=0, privileged_executions=0)
    index_raw = encoded(index)
    output.mkdir(parents=True)
    archive = output / "evidence.tar.xz"
    with tarfile.open(archive, "w:xz", preset=6, format=tarfile.PAX_FORMAT) as tape:
        def item(name, raw):
            member = tarfile.TarInfo(name)
            member.size = len(raw); member.mode = 0o644; member.mtime = 0
            tape.addfile(member, io.BytesIO(raw))
        item("index.json", index_raw)
        for key, row in sorted(blobs.items()):
            raw = row["path"].read_bytes()
            assert len(raw) == row["bytes"] and sha(raw) == key
            item("blobs/" + key, raw)
    for name, path in files.items():
        assert digest(path) == {key: records[name][key] for key in ("bytes", "sha256")}, name
    manifest = dict(schema=SCHEMA, status="RETAINED", archive=dict(path=archive.name, **digest(archive)),
        index=dict(bytes=len(index_raw), sha256=sha(index_raw)), records=len(records),
        original_file_bytes=sum(row["bytes"] for row in records.values()),
        unique_content_blobs=len(blobs), unique_content_bytes=sum(row["bytes"] for row in blobs.values()),
        lossless_content_addressing=True, original_reports_unmodified=True,
        guest_executions=0, privileged_executions=0, full_linux_acceptance="HOLD")
    write(output / "manifest.json", encoded(manifest))
    print(json.dumps(manifest, sort_keys=True))

def verify(args):
    manifest = json.loads(args.manifest.read_bytes())
    assert manifest["schema"] == SCHEMA and manifest["status"] == "RETAINED"
    assert digest(args.archive) == {key: manifest["archive"][key] for key in ("bytes", "sha256")}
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
    reports = {key: json.loads(payload(name)) for key, name in index["report_inputs"].items()}
    old, new, run, comparison, tests, patch = (reports[key] for key in
        ("baseline", "rebuilt", "build", "comparison", "tests", "patch"))
    assert run["status"] == tests["status"] == patch["status"] == "PASS"
    assert old["status"] == new["status"] == "BUILT"
    assert old["native_linked_object_count"] == new["native_linked_object_count"] == 101
    assert run["original_full_builder_gates_passed"] and run["separate_original_verify_only_passed"]
    assert [step["returncode"] for step in run["steps"]] == [0, 0]
    assert [step["label"] for step in run["steps"]] == ["build", "verify"]
    assert not old["runtime_qualified"] and not new["runtime_qualified"]
    assert comparison["all_complete_objects_equal"] and comparison["all_complete_images_equal"]
    assert comparison["all_object_text_equal"] and comparison["all_image_load_segments_equal"]
    assert len(index["object_pairs"]) == len(comparison["objects"]) == 101
    for row in index["object_pairs"]:
        a, b = payload(row["before"]), payload(row["after"])
        assert a == b
        i = row["index"]
        assert sha(a) == old["native"]["object_sha256"][i]
        assert sha(b) == new["native"]["object_sha256"][i]
        detail = comparison["objects"][i]
        assert detail["index"] == i and detail["complete_bytes_equal"]
        assert detail["before"]["sha256"] == sha(a) and detail["after"]["sha256"] == sha(b)
    for key, row in index["image_pairs"].items():
        a, b = payload(row["before"]), payload(row["after"])
        assert a == b
        for side, report, raw in (("before", old, a), ("after", new, b)):
            identity = report["executable"][key]
            assert identity["bytes"] == len(raw) and identity["sha256"] == sha(raw)
            assert comparison["images"][key][side] == identity
    sources_before, sources_after = old["source_inputs"], new["source_inputs"]
    assert set(sources_after) - set(sources_before) == {"tools/hia_python_imports.py"}
    assert not (set(sources_before) - set(sources_after))
    changed = sorted(name for name in sources_before
                     if sources_before[name]["sha256"] != sources_after[name]["sha256"])
    assert changed == sorted(row["path"] for row in patch["files"]) == comparison["source_bytes_changed"]
    for side, report in (("before", old), ("after", new)):
        prefix = index["source_roots"][side]
        for name, identity in report["source_inputs"].items():
            retained = index["records"][prefix + name]
            assert retained["sha256"] == identity["sha256"] and retained["bytes"] == identity["bytes"]
    assert tests["unit_test_groups"] == len(tests["unit_tests"]) == 12
    assert all(row["status"] == "PASS" for row in tests["unit_tests"])
    assert len(tests["component_tests"]["components"]) == 7
    assert not tests["native_loader_events"] and not tests["guest_executions"] and not tests["privileged_executions"]
    helper = payload("source/tools/hia_python_imports.py")
    test_source = payload("source/tests/test_hia_python_imports.py")
    assert sha(helper) == tests["helper"]["sha256"]
    assert sha(test_source) == tests["test_source"]["sha256"]
    for row in patch["files"]:
        name = row["path"]
        before = payload(index["source_roots"]["before"] + name)
        after = payload(index["source_roots"]["after"] + name)
        assert sha(before) == row["before_sha256"] and sha(after) == row["after_sha256"]
        component = tests["component_tests"]["components"][name]
        assert component["exact_inverse_restores_original"] and component["exact_current_tree_reference_equivalence"]
        assert component["added_members"] == ["tools/hia_python_imports.py"] and component["removed_members"] == []
    result = dict(schema="heptakernel.import-cache-saved-byte-replay.v1", status="PASS",
        archive=digest(args.archive), manifest=digest(args.manifest),
        verified_original_files=len(index["records"]), verified_original_file_bytes=manifest["original_file_bytes"],
        verified_unique_blobs=len(seen), complete_objects_identical=101, complete_ELF_files_identical=2,
        baseline_source_count=len(sources_before), rebuilt_source_count=len(sources_after),
        changed_source_members=changed, added_source_members=["tools/hia_python_imports.py"],
        recorded_unit_test_groups=12, recorded_real_component_comparisons=7,
        recorded_original_full_builder_and_separate_verifier_exit_codes=[0, 0],
        original_full_gate_reexecuted_by_saved_reader=False, saved_reader_native_compiler_executions=0,
        guest_executions=0, privileged_executions=0, runtime_qualified=False, full_linux_acceptance="HOLD")
    write(args.output, encoded(result))
    print(json.dumps(result, sort_keys=True))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("pack")
    for name in ("repo", "task", "baseline-report", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    p = commands.add_parser("verify")
    for name in ("archive", "manifest", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    (pack if args.command == "pack" else verify)(args)

if __name__ == "__main__":
    main()
