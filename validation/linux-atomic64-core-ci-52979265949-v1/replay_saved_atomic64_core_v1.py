#!/usr/bin/env python3
"""Read original atomic64 core CI traces through an explicit archive path map.

The original reports and absolute path identities are never rewritten. The
pinned verify_execution function is reused unchanged with one documented
consumer adapter: checked(row) verifies the original path's archive membership,
bytes and SHA, then returns its current retained regular-file path. No compiler,
native launcher, dlopen, worker or main from either original driver is called.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path, PurePosixPath
import re
import stat
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Saved atomic64 core CI replay requires assertions")
sys.dont_write_bytecode = True
HEAD = "720d6eb289ea849cfc81662872a4f38808deb84d"
ZIP_SHA = "7e1d34ad2966195a4956a9a7fecb66b41e3adc877a801804fae9971b16aca692"
INDEX = "linux-atomic64-unless-52979265949-1.tar.xz.index.json"
INDEX_SHA = "ffe9fb6eecfebc9b120bcb6a7f88e38cb24a39911e36f4d8429de56025d91e24"
DRIVER_SHA = "d7177e241736823160ba585a268eaa1ea41ee795b65375eceabe5aad9cf18ffe"
CI_READER_SHA = "08a0c2dcb5adf810c41214e2c1cdfac724b15846e2aacc77a95b73b88e34d1a0"
VARIANTS = ("correct", "fetch-add-returns-new", "try-cmpxchg-drops-expected")

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path)
    assert path == path.resolve(strict=True)
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
    raw = path.read_bytes()
    after = path.stat()
    assert (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw), mode=stat.S_IMODE(after.st_mode))

def safe(name):
    p = PurePosixPath(name)
    assert name and not p.is_absolute() and str(p) == name and all(x not in ("", ".", "..") for x in p.parts)
    return name

def module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

def plans(root, checkout, python):
    base = ["make", "-f", "tools/linux_atomic64_core_v1.mk", "HIA_ATOMIC64_CORE_PYTHON="+python]
    result = [dict(label="source", argv=base+["check-linux-atomic64-core-v1-source"], exit_code=0)]
    for variant in VARIANTS:
        folder = root/"atomic64-core"/variant
        build, native = folder/"build", folder/"native"
        if variant == "correct":
            argv = base+["build-linux-atomic64-core-v1",
                "HIA_ATOMIC64_CORE_COMPILER_DIR="+str(root/"toolchains/profiles/kernel"),
                "HIA_ATOMIC64_CORE_QUALIFICATION_ROOT="+str(checkout),
                "HIA_ATOMIC64_CORE_BUILD_OUTPUT="+str(build)]
        else:
            argv = [python, "-I", "-S", "-B", "tools/build_linux_atomic64_core_v1.py",
                "--compiler-dir", str(root/"toolchains/profiles/kernel"),
                "--qualification-root", str(checkout), "--source",
                str(checkout/"tests/linux_atomic64_core_v1/controls"/(variant+".hepta")),
                "--output", str(build)]
        result.append(dict(label=variant+"-build", argv=argv, exit_code=0))
        result.append(dict(label=variant+"-native", argv=base+["native-linux-atomic64-core-v1",
            "HIA_ATOMIC64_CORE_BUILD_REPORT="+str(build/"report.json"),
            "HIA_ATOMIC64_CORE_LIBRARY="+str(build/"linux-atomic64-core.so"),
            "HIA_ATOMIC64_CORE_NATIVE_OUTPUT="+str(native)], exit_code=0 if variant=="correct" else 2))
    correct = root/"atomic64-core/correct/build"
    messages = dict(source="Linux atomic64 core author requires assertions\n",
        build="Atomic64 core qualification requires assertions\n",
        native="Atomic64 core native checks require assertions\n")
    for flag in ("-O", "-OO"):
        for entry in ("source", "build", "native"):
            label = "guard-"+entry+"-"+flag[1:]
            output = root/"atomic64-core"/("forbidden-"+label)
            if entry == "source":
                args = ["tools/author_linux_atomic64_core_v1.py", "--check"]
            elif entry == "build":
                args = ["tools/build_linux_atomic64_core_v1.py", "--compiler-dir",
                    str(root/"toolchains/profiles/kernel"), "--qualification-root", str(checkout),
                    "--output", str(output)]
            else:
                args = ["tests/test_linux_atomic64_core_v1.py", "--build-report", str(correct/"report.json"),
                    "--library", str(correct/"linux-atomic64-core.so"), "--output", str(output)]
            result.append(dict(label=label, argv=[python, flag, "-I", "-S", "-B"]+args, exit_code=1,
                guard_stderr=messages[entry], guard_output=str(output)))
    return result

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--audit", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(exist_ok=False)
    report = dict(schema="heptakernel.atomic64-core-saved-ci-replay.v1", status="FAIL",
        consumer=identity(Path(__file__).resolve()), argv=sys.argv, source_commit=HEAD,
        new_hia_compiler_invocations=0, new_c_compiler_invocations=0,
        new_native_subject_calls=0, new_reference_c_calls=0, new_guest_executions=0,
        original_reports_modified=False, original_native_programs_executed=False,
        original_filesystem_versions_recreated=False, full_linux_acceptance="HOLD")
    def save():
        (output/"report.json").write_text(json.dumps(report, indent=2, sort_keys=True)+"\n")
    save()
    try:
        audit = json.loads(args.audit.read_bytes())
        assert audit["schema"] == "heptakernel.atomic64-core-ci-archive-audit.v1" and audit["status"] == "PASS"
        assert audit["source_commit"] == HEAD and audit["zip"]["sha256"] == ZIP_SHA
        assert audit["auditor"]["sha256"] == "b408cb6cd001d6543813f33a78780ae8869518a693245fbd633e53d807cb3ede"
        assert audit["all_archive_members_read_back"] and audit["retained_tree_byte_mode_readback"]
        root = Path(audit["retained_tree"]).resolve(strict=True)
        assert not output.is_relative_to(root)
        raw = (args.audit.parent/INDEX).read_bytes()
        assert sha(raw) == INDEX_SHA == audit["index"]["sha256"]
        inventory = json.loads(raw)["files"]
        touched, mapped = {}, {}
        def read_name(name):
            name = safe(name)
            expected = inventory[name]
            assert expected["kind"] == "file"
            current = identity(root/name)
            assert all(current[k] == expected[k] for k in ("bytes", "sha256", "mode"))
            touched[name] = current
            return (root/name).read_bytes()
        def parse(name):
            return json.loads(read_name(name))
        context = parse("context.json")
        assert context["status"] == "SOURCE_FREEZE_PASS" and context["source_commit"] == context["expected_commit"] == HEAD
        checkout = PurePosixPath(context["checkout"])
        original = PurePosixPath("/__w/_temp/linux-atomic64-unless-52979265949-1")
        external = {}
        for pair in parse("llist-native/report.json")["captured_inputs"].values():
            old = PurePosixPath(pair["original"]["path"])
            if not old.is_relative_to(original) and not old.is_relative_to(checkout):
                if str(old) in external:
                    assert external[str(old)]["original"] == pair["original"]
                else:
                    external[str(old)] = pair
        def checked(row):
            assert set(row) == {"path", "bytes", "sha256"}
            old = PurePosixPath(row["path"])
            assert old.is_absolute() and ".." not in old.parts
            if old.is_relative_to(original):
                name = safe(old.relative_to(original).as_posix())
            elif old.is_relative_to(checkout):
                name = "sources/"+safe(old.relative_to(checkout).as_posix())
            else:
                pair = external[str(old)]
                assert all(pair["original"][key] == value for key, value in row.items())
                name = safe(PurePosixPath(pair["captured"]).relative_to(original).as_posix())
                assert inventory[name]["mode"] == 0o400
            raw = read_name(name)
            assert len(raw) == row["bytes"] and sha(raw) == row["sha256"]
            mapped[str(old)] = name
            return root/name
        def walk(value):
            if isinstance(value, dict):
                if set(value) == {"path", "bytes", "sha256"}:
                    checked(value)
                for child in value.values():
                    walk(child)
            elif isinstance(value, list):
                for child in value:
                    walk(child)
        def old_identity(name):
            item = inventory[name]
            return dict(path=str(original/name), bytes=item["bytes"], sha256=item["sha256"])
        def source_identity(name):
            item = inventory["sources/"+name]
            return dict(path=str(checkout/name), bytes=item["bytes"], sha256=item["sha256"])
        def pair_checked(pair):
            assert set(pair) == {"original", "retained"}
            assert checked(pair["original"]).read_bytes() == checked(pair["retained"]).read_bytes()
        ci = parse("atomic64-core-readback-report.json")
        operation = parse("atomic64-core/operation.json")
        assert ci["schema"] == "heptakernel.atomic64-core-ci-campaign-readback.v1" and ci["status"] == "PASS"
        assert ci["campaign"] == operation["campaign"] == "independent-new-github-ci"
        assert ci["previous_local_full_evidence"] == "UNAVAILABLE_NOT_USED"
        assert ci["actual_return_count_known"] is ci["original_negative_reports_preserved_as_fail"] is True
        assert ci["default_runtime_adopted"] is ci["runtime_qualified"] is False
        assert ci["full_linux_acceptance"] == "HOLD"
        assert ci["new_guest_executions"] == ci["new_native_subject_calls_during_readback"] == ci["new_reference_calls_during_readback"] == 0
        assert operation["schema"] == "heptakernel.atomic64-core-ci-commands.v1"
        assert operation["status"] == "COMMANDS_COMPLETED_PENDING_INDEPENDENT_READBACK"
        walk(ci)
        walk(operation)
        driver_name = "sources/tests/test_linux_atomic64_core_v1.py"
        ci_name = "atomic64-core-report-readback.py"
        assert sha(read_name(driver_name)) == DRIVER_SHA and sha(read_name(ci_name)) == CI_READER_SHA
        reader = module(root/driver_name, "original_atomic64_core_record_decoder")
        ci_reader = module(root/ci_name, "original_atomic64_core_ci_source_decoder")
        assert reader.verify_execution.__name__ == "verify_execution"
        for name in ci_reader.REQUIRED:
            expected = context["source_inputs"][name]
            raw = read_name("sources/"+safe(name))
            assert expected["path"] == str(checkout/name)
            assert (len(raw), sha(raw), inventory["sources/"+name]["mode"]) == (
                expected["bytes"], expected["sha256"], expected["mode"])
            assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest() == expected["git_blob_sha1"]
            assert ci["source_inputs"][name] == operation["source_inputs"][name] == expected
        assert len(ci_reader.REQUIRED) == 15 and operation["source_inputs_unchanged"] is True
        for leaf in ("atomic64-core-run-campaign.py", "atomic64-core-report-readback.py"):
            read_name(leaf)
            ci_reader.inline_checked(root/"sources", root, leaf)
        expected_plans = plans(original, checkout, "/usr/bin/python3.13")
        assert len(operation["commands"]) == len(expected_plans) == 13
        guards = []
        for plan, row in zip(expected_plans, operation["commands"]):
            assert row["label"] == plan["label"] and row["argv"] == plan["argv"]
            assert row["cwd"] == str(checkout) and row["started"] is True and row["exit_code"] == plan["exit_code"]
            assert row["timed_out"] is False and row["process_group_stopped"] is True
            assert json.loads(checked(row["argv_file"]).read_bytes()) == row["argv"]
            assert checked(row["exitcode_file"]).read_text() == str(row["exit_code"])+"\n"
            for stream in ("stdout", "stderr"):
                checked(row[stream])
            if "guard_output" in plan:
                assert row["guard_refused_before_output"] is True
                assert row["guard_new_compiler_invocations"] == row["guard_new_native_calls"] == 0
                relative = PurePosixPath(plan["guard_output"]).relative_to(original).as_posix()
                assert not any(name == relative or name.startswith(relative+"/") for name in inventory)
                assert checked(row["stdout"]).read_bytes() == b""
                assert checked(row["stderr"]).read_text() == plan["guard_stderr"]
                guards.append(dict(label=plan["label"], status="REFUSED_BEFORE_OUTPUT", command=row))
        assert guards == ci["optimization_refusals"] and len(guards) == 6
        results = []
        original_checked = reader.checked
        for variant, saved_variant in zip(VARIANTS, ci["variants"]):
            assert saved_variant["variant"] == variant
            correct = variant == "correct"
            prefix = "atomic64-core/"+variant
            old_folder = original/prefix
            old_output = old_folder/"native"
            local_output = root/prefix/"native"
            build = parse(prefix+"/build/report.json")
            native = parse(prefix+"/native/report.json")
            execution = parse(prefix+"/native/worker-result.json")
            config = parse(prefix+"/native/worker-config.json")
            walk(build); walk(native); walk(execution); walk(config)
            assert build["schema"] == "heptakernel.linux-atomic64-core-build.v1" and build["status"] == "PASS"
            assert build["hia_compiler_invocations"] == 2 and build["native_subject_calls"] == build["guest_executions"] == 0
            assert build["public_exports"] == list(reader.PUBLIC) and build["locked_cmpxchg_sites"] == 12
            assert build["default_runtime_adopted"] is False and build["full_linux_acceptance"] == "HOLD"
            assert build["library"] == old_identity(prefix+"/build/linux-atomic64-core.so")
            leaves = [build[key] for key in ("library", "object", "library_text", "compiler_stdin")]
            assert [r["label"] for r in build["commands"]] == [
                "compile-0", "compile-1", "undefined", "object-disassembly", "link", "library-exports", "library-text"]
            for command in build["commands"]:
                assert command["started"] is True and command["exit_code"] == 0 and command["timed_out"] is False
                leaves.extend(command[channel] for channel in ("stdout", "stderr"))
            pairs = [build[key] for key in ("source_input", "builder_input", "original_validator", "original_lock", "qualification_report")]
            pairs.extend(build["qualification_artifacts"].values())
            for pair in pairs:
                pair_checked(pair)
                leaves.append(pair["retained"])
            for leaf in leaves:
                assert checked(leaf).is_relative_to(root/prefix/"build")
            assert build["source"] == build["source_input"]["original"]
            assert checked(build["compiler_stdin"]).read_bytes() == checked(build["source"]).read_bytes()
            for command in build["commands"][:2]:
                assert command["environment"] == {"PATH": ""} and command["stdin"] == build["compiler_stdin"]
                assert checked(command["stdout"]).read_bytes() == checked(build["object"]).read_bytes()
            assert build["compiler"]["sha256"] == build["compiler_qualification"]["artifacts"]["compiler-rebuilt-2"]
            assert set(build["qualification_artifacts"]) == set(build["compiler_qualification"]["artifacts"])
            for key, pair in build["qualification_artifacts"].items():
                assert pair["retained"]["sha256"] == build["compiler_qualification"]["artifacts"][key]
            source_name = "src/linux_atomic64_core_v1.hepta" if correct else "tests/linux_atomic64_core_v1/controls/"+variant+".hepta"
            assert build["source"] == native["subject_source"] == source_identity(source_name)
            if correct:
                assert build["source"]["sha256"] == "b0d728425c01242dc3af302d23c0a41849524a6de08693c71a54dad413b475cf"
            else:
                raw = checked(build["source"]).read_bytes()
                assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest() == ci_reader.CONTROL_BLOBS[variant]
            assert native["schema"] == "heptakernel.linux-atomic64-core-native.v1"
            assert execution["schema"] == "heptakernel.linux-atomic64-core-native-worker.v1"
            assert native["status"] == execution["status"] == ("PASS" if correct else "FAIL")
            assert native["execution"] == execution
            assert native["behavioral_mismatch"] is execution["behavioral_mismatch"] is (not correct)
            assert native["native_call_count_known"] is execution["native_call_count_known"] is True
            assert native["final_custody_readback_completed"] is True
            assert native["hia_compiler_invocations"] == native["guest_executions"] == 0
            assert native["reference_c_compiler_invocations"] == 1
            for key in ("default_runtime_adopted", "runtime_qualified", "hardware_or_guest_kernel_claimed", "weak_memory_model_proof_claimed"):
                assert native[key] is False
            assert native["full_linux_acceptance"] == "HOLD"
            assert native["linux_reference_revision"] == "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
            assert native["build_report"]["original"] == old_identity(prefix+"/build/report.json")
            assert native["library_input"]["original"] == build["library"]
            assert native["subject_source_retained"]["original"] == build["source_input"]["retained"]
            assert native["subject_text_input"]["original"] == build["library_text"]
            for key, name in (("test_driver", "tests/test_linux_atomic64_core_v1.py"),
                ("transport_input", "tests/linux_atomic64_core_native_transport_v1.c"),
                ("abi_input", "compatibility/linux-atomic64-core-v1-abi.json")):
                assert native[key]["original"] == source_identity(name)
            for key in ("build_report", "library_input", "subject_source_retained", "subject_text_input", "test_driver", "transport_input", "abi_input"):
                pair_checked(native[key])
            assert native["build_profile_qualification"] == build["compiler_qualification"]
            assert set(native["linux_original_headers"]) == set(reader.HEADERS)
            for name, (tree, digest) in reader.HEADERS.items():
                pair = native["linux_original_headers"][name]
                pair_checked(pair)
                assert pair["original"] == source_identity("tests/linux_reference/"+tree+"/"+name)
                assert pair["original"]["sha256"] == digest
            assert set(native["host_transport_shims"]) == set(reader.SHIMS)
            for name, body in reader.SHIMS.items():
                assert checked(native["host_transport_shims"][name]) == local_output/"host-transport"/name
                assert checked(native["host_transport_shims"][name]).read_text() == body
            assert native["reference_library"] == old_identity(prefix+"/native/linux-atomic64-core-reference.so")
            assert native["reference_library_text"] == old_identity(prefix+"/native/reference.file.text")
            assert native["worker_result"] == old_identity(prefix+"/native/worker-result.json")
            assert native["worker_configuration"] == old_identity(prefix+"/native/worker-config.json")
            assert config == dict(output=str(old_output), test_driver=native["test_driver"]["retained"],
                subject_text=native["subject_text_input"]["retained"],
                subject_library=native["library_input"]["retained"], reference_library=native["reference_library"])
            assert [r["label"] for r in native["commands"]] == [
                "compile-original-linux-reference", "reference-exports", "reference-disassembly", "native-worker"]
            for i, command in enumerate(native["commands"]):
                assert command["started"] is True and command["exit_code"] == (0 if i<3 or correct else 1)
                assert command["timed_out"] is False and command["process_group_stopped"] is True
                assert command["stdout_captured"] is command["stderr_captured"] is True
            worker_argv = native["commands"][3]["argv"]
            assert worker_argv == ["/usr/bin/python3.13", "-I", "-S", "-B",
                native["test_driver"]["retained"]["path"], "--worker", native["worker_configuration"]["path"]]
            summary_keys = ("status", "native_subject_calls", "native_reference_calls", "native_call_count_known",
                "sequential_cases", "concurrent_trials", "mixed_set_rmw_trials", "behavioral_mismatch")
            assert json.loads(checked(native["commands"][3]["stdout"]).read_bytes()) == {k: execution[k] for k in summary_keys}
            assert checked(native["commands"][3]["stderr"]).read_bytes() == b""
            receipts = {r["label"]: r for r in execution["sealed_images"]}
            assert set(receipts) == {"subject", "reference"} and len(execution["sealed_images"]) == 2
            assert execution["complete_sealed_images_unchanged"] is True
            assert len(execution["loaded_text_observations"]) == 4
            for row in execution["loaded_text_observations"]:
                side = row["label"]; receipt = receipts[side]
                assert receipt["seals"] == 15
                assert all(receipt[k] == config[side+"_library"][k] for k in ("bytes", "sha256"))
                symbol = "f0" if side == "subject" else "oracle_f0"
                text, virtual, value = reader.elf_text(checked(config[side+"_library"]), symbol)
                assert row["symbol"] == symbol and row["text_virtual"] == virtual and row["symbol_virtual"] == value
                assert row["symbol_address"] == row["load_bias"]+value and row["load_bias"] > 0
                assert row["text_bytes"] == len(text) and row["file_text_sha256"] == sha(text)
                assert checked(row["loaded_text"]).read_bytes() == text
                assert checked(config["subject_text"] if side=="subject" else native["reference_library_text"]).read_bytes() == text
                first = row["load_bias"]+virtual; end = first+len(text); spans = []
                for line in row["mapped_file_segments"]:
                    fields = line.split(maxsplit=5)
                    assert len(fields) == 6 and int(fields[4]) == receipt["inode"]
                    assert tuple(int(x,16) for x in fields[3].split(":")) == (receipt["device_major"], receipt["device_minor"])
                    assert fields[1].startswith("r-x") and "w" not in fields[1]
                    left, right = (int(x,16) for x in fields[0].split("-"))
                    assert right > first and left < end
                    spans.append((max(first,left), min(end,right)))
                cursor = first
                for left, right in sorted(spans):
                    assert left == cursor and right > left
                    cursor = right
                assert cursor == end
            reader.checked = checked
            try:
                persisted = reader.verify_execution(local_output, execution, config)
            finally:
                reader.checked = original_checked
            assert persisted == native["independent_return_counts"] == parse(prefix+"/native/readback.json")
            assert persisted == saved_variant["independent_return_counts"]
            assert persisted["status"] == "PASS" and persisted["functional_status"] == ("PASS" if correct else "FAIL")
            assert persisted["new_native_calls"] == 0
            events = [json.loads(line) for line in checked(execution["case_stream"]).read_text().splitlines()]
            if correct:
                assert execution["sequential_cases"] == execution["sequential_return_comparisons"] == 8146
                assert execution["concurrent_trials"] == len(execution["concurrent_observations"]) == 26
                assert execution["mixed_set_rmw_trials"] == len(execution["mixed_set_rmw_observations"]) == 64
                assert execution["eight_native_pthreads"] is True and execution["mixed_set_rmw_native_pthreads"] == 2
                assert execution["python_callbacks_in_native_threads"] is execution["internal_hia_cas_retries_counted"] is False
                assert persisted["parallel_records"] == 52 and persisted["mixed_set_rmw_records"] == 128
                for side in ("subject", "reference"):
                    assert all(execution["per_export_"+side+"_returns"])
                for kind, key in (("parallel", "concurrent_observations"), ("mixed-set-rmw", "mixed_set_rmw_observations")):
                    observations = execution[key]
                    rows = [event for event in events if event["kind"] == kind]
                    assert len(rows) == 2*len(observations)
                    for event in rows:
                        observation = observations[event["trial"]]
                        side = event["observation"]["implementation"]
                        assert event["observation"] == observation[side]
                        assert all(observation[k] == value for k, value in event.items() if k!="observation")
            else:
                n = 1 if variant == "fetch-add-returns-new" else 2
                failure = execution["first_failure"]
                assert failure["export"] == ("f12" if n==1 else "f15")
                assert failure["kind"] == "control-sensitive" and failure["case"] == n-1
                assert native["native_subject_calls"] == native["native_reference_calls"] == n
                assert len(events) == persisted["sequential_return_events"] == execution["sequential_attempts"] == n
                assert execution["sequential_cases"] == execution["sequential_return_comparisons"] == n-1
                assert execution["concurrent_trials"] == execution["mixed_set_rmw_trials"] == 0
                assert execution["concurrent_observations"] == execution["mixed_set_rmw_observations"] == []
                assert all(failure[k] == value for k, value in events[-1].items())
                before = read_name(prefix+"/native/failure-before.bin")
                subject = read_name(prefix+"/native/failure-subject.bin")
                reference = read_name(prefix+"/native/failure-reference.bin")
                assert len(before) == len(subject) == len(reference) >= 1024
                assert sha(subject) == failure["subject_after_sha256"] and sha(reference) == failure["reference_after_sha256"]
                words = lambda b:[int.from_bytes(b[64+8*i:72+8*i], "little") for i in range(17)]
                assert words(before) == [int(x,16) for x in failure["input_words"]]
                if n == 1:
                    assert failure["reason"] == "Native return differs from original Linux C"
                    assert subject == reference and failure["expected_return"] == failure["old"]
                    assert failure["actual"] == (failure["old"]+failure["operand"])&((1<<64)-1)
                    assert failure["actual"] != failure["expected_return"]
                else:
                    assert failure["reason"] == "Native memory differs from original Linux C"
                    assert failure["actual"] == failure["expected_return"] == 0
                    assert words(subject)[0] == failure["expected"] and words(reference)[0] == failure["old"]
                    assert words(subject)[8] == words(reference)[8] == failure["old"]
            for side in ("subject", "reference"):
                assert persisted["native_"+side+"_calls"] == native["native_"+side+"_calls"] == saved_variant["observed_"+side+"_calls"]
            assert saved_variant["original_native_status"] == native["status"]
            status = "PASS" if correct else "CONTROL_REJECTED_PASS"
            assert saved_variant["status"] == status
            results.append(dict(variant=variant, status=status, original_native_status=native["status"],
                subject_calls=native["native_subject_calls"], reference_calls=native["native_reference_calls"],
                sequential_return_events=persisted["sequential_return_events"],
                parallel_records=persisted["parallel_records"], mixed_set_rmw_records=persisted["mixed_set_rmw_records"],
                return_readback=persisted, original_native_report=old_identity(prefix+"/native/report.json")))
        assert len(ci["variants"]) == len(results) == 3
        totals = dict(subject=sum(x["subject_calls"] for x in results), reference=sum(x["reference_calls"] for x in results))
        assert totals["subject"] == ci["campaign_native_subject_calls"] and totals["reference"] == ci["campaign_native_reference_calls"]
        assert ci["campaign_hia_compiler_invocations"] == 6 and ci["campaign_reference_c_compiler_invocations"] == 3
        for name, row in inventory.items():
            if name.startswith("atomic64-core/") and row["kind"] == "file":
                read_name(name)
        for name in list(touched):
            read_name(name)
        mapping = dict(original_checkout=str(checkout), original_run_root=str(original),
            retained_root=str(root), original_to_archive=mapped,
            external_files_bound_to_original_llist_captures=external,
            original_reports_unchanged=True, historical_filesystem_ids_not_recreated=True)
        (output/"path-mapping.json").write_text(json.dumps(mapping, indent=2, sort_keys=True)+"\n")
        (output/"variant-readbacks.json").write_text(json.dumps(results, indent=2, sort_keys=True)+"\n")
        report.update(status="PASS", observed_subject_calls=totals["subject"], observed_reference_calls=totals["reference"],
            variants=results, optimization_refusals=6, original_hia_compiler_invocations=6,
            original_reference_c_compiler_invocations=3, original_source_reader=identity(root/driver_name),
            original_ci_readback=identity(root/"atomic64-core-readback-report.json"),
            archive_audit=identity(args.audit.resolve()), path_mapping=identity(output/"path-mapping.json"),
            variant_readbacks=identity(output/"variant-readbacks.json"), touched_files_read_back=len(touched),
            original_verify_execution_body_unchanged=True, original_checked_adapter="explicit fixed archive member mapping",
            new_clock_admissions=0, previous_local_evidence_used=False)
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        save()
    print(json.dumps(report, sort_keys=True))

if __name__ == "__main__":
    main()
