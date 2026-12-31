#!/usr/bin/env python3
"""Re-read fixed llist CI records without starting compilers, libraries or guests.

Original absolute paths and filesystem versions remain historical facts in the
saved reports. A separate explicit archive mapping binds those paths to retained
bytes and modes; current device/inode/timestamps are never substituted into them.
Only the pinned driver's schedule, ELF and raw-record decoder functions run.
"""
import argparse
import ast
import hashlib
import importlib.util
import json
from pathlib import Path, PurePosixPath
import re
import stat
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Saved llist CI replay requires assertions")
sys.dont_write_bytecode = True
HEAD = "700136703d8f484c28f867c338a041514bb59210"
ZIP_SHA = "18ed4fac8b506ae3f560460ee5744ac2e29fd67526bc0285e9178baa9dfbd1ac"
INDEX = "linux-atomic64-unless-52976971449-1.tar.xz.index.json"
INDEX_SHA = "6162497ac95945061a0faf09dea3e607398005907a391fec303eb07444e9f0ee"
DRIVER_SHA = "cdb07b2a0d6f3956482d672d34d77a7fcc5aa56c298df3223c2ea7ad8768e6c8"
CI_READER_SHA = "8f5f52e134babaf6eeaa9d9f9b634e5d6e88d42577c6a0066f96b2f835954564"

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path)
    assert path == path.resolve(strict=True) and stat.S_ISREG(path.lstat().st_mode)
    before = path.stat()
    raw = path.read_bytes()
    after = path.stat()
    assert (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
    return dict(path=str(path), bytes=len(raw), sha256=digest(raw), mode=stat.S_IMODE(after.st_mode))

def safe(name):
    path = PurePosixPath(name)
    assert name and not path.is_absolute() and str(path) == name
    assert all(part not in (".", "..", "") for part in path.parts)
    return name

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--audit", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(exist_ok=False)
    report = dict(schema="heptakernel.llist-saved-ci-raw-replay.v1", status="FAIL",
        consumer=identity(Path(__file__).resolve()), argv=sys.argv,
        new_hia_compiler_invocations=0, new_c_compiler_invocations=0,
        new_native_subject_calls=0, new_reference_c_calls=0, new_guest_executions=0,
        original_reports_modified=False, original_filesystem_versions_recreated=False,
        archived_native_programs_executed=False, full_linux_acceptance="HOLD")
    def save():
        (output/"report.json").write_text(json.dumps(report, indent=2, sort_keys=True)+"\n")
    save()
    try:
        audit = json.loads(args.audit.read_bytes())
        assert audit["schema"] == "heptakernel.llist-ci-archive-audit.v1" and audit["status"] == "PASS"
        assert audit["source_commit"] == HEAD and audit["zip"]["sha256"] == ZIP_SHA
        assert audit["all_archive_members_read_back"] and audit["retained_tree_byte_mode_readback"]
        assert audit["auditor"]["sha256"] == "a782bc7da22a246418ad9a5727c60d8389277485be4df3b9a4bfeaba67dd0cb2"
        root = Path(audit["retained_tree"]).resolve(strict=True)
        assert not output.is_relative_to(root)
        index_raw = (args.audit.parent/INDEX).read_bytes()
        assert digest(index_raw) == INDEX_SHA == audit["index"]["sha256"]
        outer = json.loads(index_raw)["files"]
        touched = {}
        def read_name(name):
            name = safe(name)
            expected = outer[name]
            assert expected["kind"] == "file"
            actual = identity(root/name)
            assert all(actual[key] == expected[key] for key in ("bytes", "sha256", "mode"))
            touched[name] = actual
            return (root/name).read_bytes()
        def parse(name):
            return json.loads(read_name(name))
        context = parse("context.json")
        assert context["status"] == "SOURCE_FREEZE_PASS"
        assert context["source_commit"] == context["expected_commit"] == HEAD
        checkout = PurePosixPath(context["checkout"])
        build = parse("llist-build/report.json")
        native = parse("llist-native/report.json")
        ci = parse("llist-readback-report.json")
        saved_raw = parse("llist-native/readback.json")
        original_root = PurePosixPath(build["library"]["path"]).parent.parent
        assert original_root == PurePosixPath("/__w/_temp/linux-atomic64-unless-52976971449-1")
        native_dir = original_root/"llist-native"
        captured = native["captured_inputs"]
        external = {}
        for label, pair in captured.items():
            safe(label)
            assert PurePosixPath(pair["captured"]) == native_dir/"inputs"/label
            old = pair["original"]
            original_path = PurePosixPath(old["path"])
            if not original_path.is_relative_to(original_root) and not original_path.is_relative_to(checkout):
                if str(original_path) in external:
                    assert external[str(original_path)]["original"] == old
                else:
                    external[str(original_path)] = pair
        def locate(row):
            path = PurePosixPath(row["path"])
            assert path.is_absolute() and ".." not in path.parts
            if path.is_relative_to(original_root):
                return safe(path.relative_to(original_root).as_posix()), False
            if path.is_relative_to(checkout):
                return "sources/"+safe(path.relative_to(checkout).as_posix()), False
            pair = external[str(path)]
            assert all(pair["original"][key] == value for key, value in row.items())
            return safe(PurePosixPath(pair["captured"]).relative_to(original_root).as_posix()), True
        def checked(row):
            assert {"path", "bytes", "sha256"} <= set(row)
            name, historical_external = locate(row)
            raw = read_name(name)
            assert len(raw) == row["bytes"] and digest(raw) == row["sha256"]
            if "mode" in row and not historical_external:
                assert outer[name]["mode"] == row["mode"]
            if historical_external:
                assert outer[name]["mode"] == 0o400
            if "version" in row:
                version = row["version"].split(":")
                assert len(version) == 5 and all(re.fullmatch("[0-9]+", x) for x in version)
                assert int(version[2]) == row["bytes"]
            return raw
        def walk(value):
            if isinstance(value, dict):
                if {"path", "bytes", "sha256"} <= set(value):
                    checked(value)
                for child in value.values():
                    walk(child)
            elif isinstance(value, list):
                for child in value:
                    walk(child)
        def basic(row):
            return {key: row[key] for key in ("path", "bytes", "sha256")}
        def archive_basic(name):
            row = outer[name]
            return dict(path=str(original_root/name), bytes=row["bytes"], sha256=row["sha256"])
        for value in (build, native, ci):
            walk(value)
        for label, pair in captured.items():
            copied = "llist-native/inputs/"+label
            assert outer[copied]["mode"] == 0o400
            assert read_name(copied) == checked(pair["original"])
        assert basic(captured["build-report.json"]["original"]) == archive_basic("llist-build/report.json")
        assert build["schema"] == "heptakernel.linux-llist-build.v1" and build["status"] == "PASS"
        assert build["hia_compiler_invocations"] == 2
        assert build["native_subject_calls"] == build["guest_executions"] == 0
        assert build["public_exports"] == ["f"+str(i) for i in range(8)]
        assert build["locked_cmpxchg_sites"] == 13
        assert build["default_runtime_adopted"] is False and build["full_linux_acceptance"] == "HOLD"
        assert native["schema"] == "heptakernel.linux-llist-native-qualification.v1"
        assert native["status"] == native["candidate_functional_result"] == "PASS" and native["variant"] == "correct"
        assert native["native_qualified"] is native["actual_return_count_known"] is True
        assert native["all_original_inputs_unchanged"] is True and native["first_counterexample"] is None
        assert native["hia_compiler_invocations"] == native["guest_executions"] == 0
        assert native["c_compiler_invocations"] == 2 and native["native_driver_invocations"] == 1
        assert native["runtime_integrated"] is False and native["full_linux_acceptance"] == "HOLD"
        assert build["source"]["path"] == str(checkout/"src/linux_llist_v1.hepta")
        assert build["library"] == archive_basic("llist-build/linux-llist.so")
        assert checked(build["compiler_stdin"]) == checked(build["source"])
        for key in ("library", "object", "library_text", "compiler", "compiler_stdin"):
            label = {"library_text": "library-text", "compiler_stdin": "compiler-stdin"}.get(key, key)
            assert basic(captured["build-proof/"+label]["original"]) == build[key]
        for key in ("source_input", "builder_input", "original_validator", "original_lock", "qualification_report"):
            for side in ("original", "retained"):
                assert basic(captured["build-proof/"+key+"/"+side]["original"]) == build[key][side]
            assert checked(build[key]["original"]) == checked(build[key]["retained"])
        assert build["source_input"]["original"] == build["source"]
        assert build["builder_input"]["original"]["path"] == str(checkout/"tools/build_linux_llist_v1.py")
        for name, pair in build["qualification_artifacts"].items():
            for side in ("original", "retained"):
                assert basic(captured["build-proof/qualification_artifacts/"+name+"/"+side]["original"]) == pair[side]
            assert checked(pair["original"]) == checked(pair["retained"])
        assert build["compiler"]["sha256"] == build["compiler_qualification"]["artifacts"]["compiler-rebuilt-2"]
        assert checked(build["compiler"]) == checked(build["qualification_artifacts"]["compiler-rebuilt-2"]["original"])
        for name, row in build["tools"].items():
            assert basic(captured["build-proof/tools/"+name]["original"]) == row
        assert [r["label"] for r in build["commands"]] == [
            "compile-0", "compile-1", "undefined", "object-disassembly", "link", "library-exports", "library-text"]
        for row in build["commands"]:
            assert row["started"] is True and row["exit_code"] == 0 and row["timed_out"] is False
            for channel in ("stdout", "stderr"):
                assert basic(captured["build-proof/commands/"+row["label"]+"."+channel]["original"]) == row[channel]
            if row["label"].startswith("compile-"):
                assert row["argv"] == [build["compiler"]["path"]] and row["environment"] == {"PATH": ""}
                assert row["stdin"] == build["compiler_stdin"]
                assert checked(row["stdout"]) == checked(build["object"])
        assert checked(build["commands"][2]["stdout"]) == b""
        ci_source = read_name("llist-report-readback.py")
        assert digest(ci_source) == CI_READER_SHA
        requirements = [node for node in ast.parse(ci_source).body if isinstance(node, ast.Assign)
            and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "REQUIRED"]
        assert len(requirements) == 1
        required = ast.literal_eval(requirements[0].value)
        assert len(required) == 18 and len(set(required)) == 18
        for name in required:
            old = context["source_inputs"][name]
            assert old["path"] == str(checkout/name)
            raw = read_name("sources/"+safe(name))
            assert (len(raw), digest(raw), outer["sources/"+name]["mode"]) == (
                old["bytes"], old["sha256"], old["mode"])
            assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest() == old["git_blob_sha1"]
            assert ci["source_inputs"][name] == old
            if name.startswith(("tests/", "compatibility/")):
                source_old = captured["source-tree/"+name]["original"]
                assert basic(source_old) == basic(old) and source_old["mode"] == old["mode"]
        reader_path = root/"sources/tests/test_linux_llist_v1.py"
        assert digest(read_name("sources/tests/test_linux_llist_v1.py")) == DRIVER_SHA
        spec = importlib.util.spec_from_file_location("llist_original_saved_record_decoder", reader_path)
        reader = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(reader)
        schedule_raw = read_name("sources/tests/linux_llist_native_v1/scenario-plan.json")
        schedule = json.loads(schedule_raw)
        reader.validate_schedule(schedule, read_name("sources/tests/linux_llist_native_v1/scenario_plan.h"))
        assert native["schedule"] == dict(bytes=len(schedule_raw), sha256=digest(schedule_raw),
            sequential_calls=51, private_data_controls=2, concurrency_modes=["mpsc-del-first", "mpmc-del-all"])
        abi = read_name("sources/compatibility/linux-llist-v1-abi.json")
        assert native["caller_contract"] == dict(bytes=len(abi), sha256=digest(abi),
            git_blob_sha1=hashlib.sha1(b"blob "+str(len(abi)).encode()+b"\0"+abi).hexdigest())
        assert len(abi) == 4856 and native["caller_contract"]["git_blob_sha1"] == "bb4ee714315d215bc63108fe3ccf39b0d95be76d"
        candidate_image = reader.elf(checked(build["library"]), reader.PUBLIC)
        transport = native["compiled_c_transport"]
        assert transport["original_c_bodies_unmodified"] is True
        assert basic(transport["reference"]) == archive_basic("llist-native/reference.so")
        assert basic(transport["driver"]) == archive_basic("llist-native/native-driver")
        reference_image = reader.elf(checked(transport["reference"]),
            ["ref_f"+str(i) for i in range(8)]+["llist_del_first", "llist_del_first_this", "llist_reverse_order"])
        assert reference_image == transport["reference_image"]
        assert native["admitted_completed_build"] == dict(
            report_sha256=outer["llist-build/report.json"]["sha256"], source_sha256=build["source"]["sha256"],
            hia_compiler_invocations=2, build_native_subject_calls=0,
            library=candidate_image, fresh_native_runner_hia_compiler_invocations=0)
        assert (build["library_text"]["bytes"], build["library_text"]["sha256"]) == (
            candidate_image["text_bytes"], candidate_image["text_sha256"])
        assert [r["label"] for r in native["commands"]] == ["compile-reference", "compile-driver", "native"]
        for row in native["commands"]:
            assert row["started"] is True and row["exit_code"] == 0 and row["timed_out"] is False
            assert row["cwd"] == str(native_dir)
            assert row["environment"] == {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}
        support = native_dir/"inputs/source-tree/tests/linux_llist_native_v1"
        original = native_dir/"inputs/source-tree/tests/linux_reference/llist_v1_locked"
        cc = captured["tools/c-compiler"]["original"]["path"]
        assert native["commands"][0]["argv"] == [
            cc, "-std=gnu11", "-O2", "-fPIC", "-fno-strict-aliasing", "-fno-stack-protector", "-shared",
            "-nostdlib", "-Wl,-Bsymbolic,--no-undefined,-z,noexecstack",
            "-I"+str(support/"reference_shim"), "-I"+str(original/"include"),
            str(original/"lib/llist.c"), str(support/"reference_transport.c"), "-o", str(native_dir/"reference.so")]
        assert native["commands"][1]["argv"] == [
            cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-fno-strict-aliasing", "-pthread",
            str(support/"native_driver.c"), "-ldl", "-o", str(native_dir/"native-driver")]
        argv = native["commands"][2]["argv"]
        assert len(argv) == 4 and argv[0] == str(native_dir/"native-driver") and argv[3] == str(native_dir/"driver")
        assert argv[1] != argv[2] and all(re.fullmatch(r"/proc/self/fd/[0-9]+", x) for x in argv[1:3])
        summary = parse("llist-native/driver/summary.json")
        assert json.loads(checked(native["commands"][2]["stdout"])) == summary
        assert checked(native["commands"][2]["stderr"]) == b""
        raw_readback = reader.verify_driver(root/"llist-native/driver", schedule, "correct",
            dict(candidate=candidate_image, reference=reference_image))
        assert raw_readback == saved_raw == native["independent_persisted_readback"] == ci["persisted_raw_readback"]
        assert raw_readback["status"] == "PASS" and raw_readback["native_qualified"] is True
        assert raw_readback["persisted_raw_evidence_read_back"] is True and raw_readback["new_native_calls_during_readback"] == 0
        assert raw_readback["sequential"]["calls_per_side"] == 51 and raw_readback["sequential"]["data_controls"] == 2
        assert [(r["phase"], r["side"], r["name"]) for r in raw_readback["phases"]] == [
            (0, "reference", "mpsc-del-first"), (0, "candidate", "mpsc-del-first"),
            (1, "reference", "mpmc-del-all"), (1, "candidate", "mpmc-del-all")]
        for side, total in (("candidate", "candidate_native_calls_returned"), ("reference", "reference_c_calls_returned")):
            phases = [r for r in raw_readback["phases"] if r["side"] == side]
            assert sum(r["nodes"] for r in phases) == 8192 and all(r["nodes"] == 4096 for r in phases)
            assert type(native[total]) is int and native[total] > 0
            assert native[total] == raw_readback[total] == summary[total] == 51+sum(r["returned_calls"] for r in phases)
        inner = json.loads(checked(native["artifact_index"]))
        assert inner["schema"] == "heptakernel.linux-llist-native-artifacts.v1"
        inventory = {}
        for row in inner["files"]:
            name = safe(row["relative"])
            assert name not in inventory and PurePosixPath(row["path"]) == native_dir/name
            checked(row)
            inventory[name] = row
        actual = {p.relative_to(root/"llist-native").as_posix() for p in (root/"llist-native").rglob("*")
            if p.is_file() and p.name not in ()}
        assert actual-{"report.json", "artifact-index.json"} == set(inventory)
        assert ci["retained_artifact_files"] == len(inventory) == 206
        assert ci["schema"] == "heptakernel.llist-ci-readback.v1" and ci["status"] == "PASS"
        assert ci["actual_return_count_known"] is True
        assert ci["observed_candidate_calls"] == native["candidate_native_calls_returned"]
        assert ci["observed_reference_calls"] == native["reference_c_calls_returned"]
        assert ci["source_error_controls_executed_in_this_ci"] == ci["optimization_refusal_controls_executed_in_this_ci"] == 0
        prefix = ["make", "-f", "tools/linux_llist_v1.mk", "HIA_LLIST_PYTHON=/usr/bin/python3"]
        commands = {
            "llist-source": prefix+["check-linux-llist-v1-source"],
            "llist-build": prefix+["build-linux-llist-v1",
                "HIA_LLIST_COMPILER_DIR="+str(original_root/"toolchains/profiles/kernel"),
                "HIA_LLIST_QUALIFICATION_ROOT="+str(checkout),
                "HIA_LLIST_BUILD_OUTPUT="+str(original_root/"llist-build")],
            "llist-native": prefix+["native-linux-llist-v1",
                "HIA_LLIST_BUILD_REPORT="+str(original_root/"llist-build/report.json"),
                "HIA_LLIST_LIBRARY="+str(original_root/"llist-build/linux-llist.so"),
                "HIA_LLIST_NATIVE_OUTPUT="+str(native_dir)]}
        for label, expected in commands.items():
            assert parse(label+".argv.json") == expected
            assert read_name(label+".exitcode") == b"0\n"
            for suffix in ("argv.json", "exitcode", "stdout", "stderr"):
                assert ci["make_commands"][label][suffix] == archive_basic(label+"."+suffix)
        for name in list(touched):
            read_name(name)
        mapping = dict(original_checkout=str(checkout), original_run_root=str(original_root),
            retained_root=str(root), external_captured_files=external,
            historical_versions_preserved_in_original_reports=True,
            current_versions_claimed_equal_to_historical_versions=False)
        (output/"path-mapping.json").write_text(json.dumps(mapping, indent=2, sort_keys=True)+"\n")
        (output/"raw-readback.json").write_text(json.dumps(raw_readback, indent=2, sort_keys=True)+"\n")
        report.update(status="PASS", source_commit=HEAD, archive_audit=identity(args.audit.resolve()),
            original_native_report=identity(root/"llist-native/report.json"),
            original_ci_readback=identity(root/"llist-readback-report.json"),
            original_driver=identity(reader_path), path_mapping=identity(output/"path-mapping.json"),
            raw_readback=identity(output/"raw-readback.json"), retained_artifact_files=len(inventory),
            source_files_verified=len(required), touched_files_read_back=len(touched),
            observed_candidate_calls=native["candidate_native_calls_returned"],
            observed_reference_calls=native["reference_c_calls_returned"],
            sequential_calls_per_side=51, private_data_controls=2, concurrency_phases=4,
            concurrency_modes=2, nodes_per_side=8192, original_pure_decoder_invoked=True,
            source_error_controls_executed_in_this_ci=0, optimization_refusal_controls_executed_in_this_ci=0,
            original_build_hia_compiler_invocations=2, original_native_c_compiler_invocations=2,
            original_native_driver_invocations=1)
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        save()
    print(json.dumps(report, sort_keys=True))

if __name__ == "__main__":
    main()
