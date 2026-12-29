#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay ordinary fstat/stat/lstat/newfstatat evidence; never run a native payload."""
from pathlib import Path, PurePosixPath
import argparse, copy, gzip, hashlib, importlib, itertools, json, re, sys, tarfile, tempfile
assert not sys.flags.optimize and __debug__
NAMES = ("fstat", "path-stat", "newfstatat")
COUNTS = {"fstat": 5920, "path-stat": 18671, "newfstatat": 14715}
SCHEMA = "heptakernel.vfs-stat-native-evidence.v1"

def strict(pairs):
    result = {}
    for key, value in pairs:
        assert key not in result, ("duplicate JSON key", key)
        result[key] = value
    return result

def read_json(raw):
    return json.loads(raw, object_pairs_hook=strict)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    data = Path(path).read_bytes()
    return dict(bytes=len(data), sha256=sha(data))

def safe(name):
    path = PurePosixPath(name)
    assert name and not name.startswith("/") and "\\" not in name
    assert str(path) == name and all(x not in ("", ".", "..") for x in path.parts)
    return name

def unpack(archive, expected, work):
    before = identity(archive)
    assert re.fullmatch("[0-9a-f]{64}", expected) and before["sha256"] == expected
    observed, total = {}, 0
    with tarfile.open(archive, "r:xz") as stream:
        for member in stream:
            name = safe(member.name)
            assert name not in observed and member.isfile() and not member.issparse()
            assert not member.linkname and not (member.mode & 0o6000)
            assert len(observed) < 2000 and 0 <= member.size <= 64 * 1024 * 1024
            total += member.size
            assert total <= 256 * 1024 * 1024
            raw = stream.extractfile(member).read()
            assert len(raw) == member.size
            path = work / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as output:
                output.write(raw)
            observed[name] = dict(bytes=len(raw), sha256=sha(raw), mode=member.mode)
    manifest = read_json((work / "MANIFEST.json").read_bytes())
    assert manifest["schema"] == SCHEMA + ".manifest"
    assert set(observed) == set(manifest["files"]) | {"MANIFEST.json"}
    assert all(observed[name] == row for name, row in manifest["files"].items())
    assert identity(archive) == before
    return manifest, dict(archive=before, members=len(observed), uncompressed_bytes=total,
                         all_members_reread=True,
                         no_links_duplicates_missing_extra_or_traversal=True)

def checked(work, manifest, name, expected=None):
    path = work / safe(name)
    row = manifest["files"][name]
    actual = identity(path)
    assert actual == {key: row[key] for key in ("bytes", "sha256")}
    if expected is not None:
        assert actual == {key: expected[key] for key in ("bytes", "sha256")}
    return path

def check_package(package):
    assert package["schema"] == SCHEMA
    assert package["scope"] == dict(guest_executions=0, privileged_executions=0,
        default_runtime_adopted=False, runtime_qualified=False, full_linux_acceptance="HOLD")
    assert package["trace_calls"] == COUNTS
    assert package["trace_records"] == sum(COUNTS.values()) == 39306
    assert package["fstat_supplemental_native_calls"] == 169
    assert package["raw_linux_reference_calls"] == 130
    assert package["total_original_native_calls"] == 39475
    assert set(package["reports"]) == set(NAMES)
    assert package["original_cli_sources_unchanged"] is True

def check_report(name, report):
    assert report["status"] == "PASS" and report["full_linux_acceptance"] == "HOLD"
    if name == "fstat":
        assert report["guest_executions"] == 0 and report["full_fstat_qualification"] is False
        assert report["campaign"]["calls"] == 5920
        assert report["linux"]["calls"] == 130 and report["guards"]["calls"] == 39
        assert report["linux"]["pinned_linux_booted"] is False
        assert report["linux"]["full_linux_fstat_qualified"] is False
        assert report["all_sources_and_tools_reread"]
    else:
        assert report["runtime_qualified"] is False
        scope = report["scope"]
        assert scope["guest_boots"] == scope["guest_syscall_entries"] == 0
        assert scope["privileged_executions"] == scope["raw_linux_reference_calls"] == 0
        assert not scope["runtime_integrated"] and not scope["physical_memory_access"]
        assert scope["caller_owned_arrays"] and not scope["actual_user_transport"]
        assert report["native_calls"] == report["campaign"]["native_calls"] == COUNTS[name]
        assert report["pure_preflight"]["model_cases"] == COUNTS[name]
        assert report["compiled_build"]["status"] == "COMPILED"
        assert report["all_sources_tools_objects_reread"] and report["complete_loaded_text_reread"]

def check_receipts(work, manifest, package):
    receipt = read_json(checked(work, manifest, "runs/acquisition/tool-receipts.json").read_bytes())
    assert set(receipt["tasks"]) == set(NAMES)
    jobs = {}
    for name in NAMES:
        task = receipt["tasks"][name]
        launch, terminal, logs = task["launch"], task["terminal"], task["logs"]
        assert launch["job"]["launch_state"] == "launched" and launch["launch"]["ok"]
        job = launch["job"]
        assert job["id"] == terminal["job_id"] == logs["job_id"]
        assert terminal["state"] == "succeeded" and terminal["exit_code"] == 0
        assert not terminal["cancelled"] and not terminal["timed_out"]
        assert terminal["output_complete"] and terminal["output_durable"]
        assert terminal["terminal_publication_confirmed"]
        script = "tests/test_x86_vfs_" + name.replace("-", "_") + ".py"
        assert job["executable"] == "/usr/bin/python3"
        assert job["args"][:4] == ["-I", "-S", "-B", script]
        assert job["args"][-2:] == ["--output", package["run_root"] + "/" + name]
        assert job["cwd"] == package["source_root"]
        for stream in ("stdout", "stderr"):
            row = logs[stream]
            raw = bytes.fromhex(row["bytes_hex"])
            assert row["offset"] == 0 and row["eof"]
            assert raw == row["text"].encode() and len(raw) == row["size"] == row["next_offset"]
            assert terminal["log_bytes"][stream]["stored"] == len(raw)
            assert not terminal["log_truncated"][stream]
        assert logs["stderr"]["text"] == ""
        stdout = read_json(logs["stdout"]["text"])
        assert stdout["status"] == "PASS" and stdout["native_calls"] == COUNTS[name]
        if name == "fstat":
            assert stdout["linux_calls"] == 130 and stdout["guard_calls"] == 39
        else:
            assert stdout["pure_cases"] == COUNTS[name] and stdout["full_linux_acceptance"] == "HOLD"
        jobs[name] = job["id"]
    return jobs

def restore(work, manifest, package):
    bindings = read_json(checked(work, manifest, "SOURCE_BINDINGS.json").read_bytes())
    assert bindings["source_root"] == package["source_root"]
    frozen = work / "frozen"
    frozen.mkdir()
    for relative, row in bindings["files"].items():
        safe(relative)
        assert row["original"]["path"] == package["source_root"] + "/" + relative
        assert row["copies"]
        data = None
        for name in row["copies"]:
            part = checked(work, manifest, name, row["original"]).read_bytes()
            if data is None:
                data = part
            else:
                assert data == part
        target = frozen / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as output:
            output.write(data)
    return frozen, bindings

def check_row(module, row, case, index, decode=bytes.fromhex):
    assert type(row["index"]) is int and row["index"] == index
    assert (row["group"], row["label"]) == (case.group, case.label)
    assert row["known_signed_status"] == case.known_status and row["known_inode"] == case.known_inode
    before = tuple(decode(value) for value in row["before"])
    after = tuple(decode(value) for value in row["after"])
    assert before == case.before
    wanted = module.expected(*before)
    assert row["raw_return"] == row["expected_raw_return"] == wanted["status"]
    assert row["signed_return"] == wanted["signed_status"]
    assert row["expected_phase"] == wanted["phase"]
    if case.known_status is not None:
        assert row["signed_return"] == case.known_status
    if case.known_inode is not None:
        assert wanted.get("inode") == case.known_inode
    assert after == wanted["after"]
    correct = [value.hex() for root in range(3)
               for value in (bytes([0x91 + root]) * 32, bytes([0xa1 + root]) * 32)]
    assert row["canaries_before"] == row["canaries_after"] == correct
    assert row["root_bytes_compared"] == sum(map(len, before)) and row["canary_bytes_compared"] == 192

def fstat_replay(module, path, report):
    original = module.invoke
    current, count, compared = None, 0, 0
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        def saved_invoke(unused, q, user, state):
            nonlocal current, count, compared
            line = stream.readline()
            assert line, ("missing fstat trace", count)
            current = read_json(line)
            assert set(current) == {"group", "result", "before", "after"}
            before = tuple(bytes.fromhex(value) for value in current["before"])
            after = tuple(bytes.fromhex(value) for value in current["after"])
            assert before == (bytes(q), bytes(user), bytes(state)) and len(after) == 2
            count += 1
            compared += sum(map(len, before))
            return current["result"], after[0], after[1]
        class Sink:
            def write(self, text):
                assert read_json(text) == current
        module.invoke = saved_invoke
        try:
            result = module.campaign(None, Sink())
        finally:
            module.invoke = original
        assert not stream.readline(), "extra fstat trace"
    assert result == report["campaign"] and count == 5920
    return dict(status="PASS", records=count, groups=result["groups"],
        signed_status_counts=result["results"], complete_saved_input_bytes=compared,
        authored_case_order_checked=True, recorded_after_roots=["user", "state"],
        request_and_canary_preservation="original runtime assertions; not stored per call",
        additional_native_calls=0)

def check_objects(work, manifest, package, name, report, parser):
    def bound(original, expected=None):
        prefix = package["run_root"] + "/"
        assert original.startswith(prefix)
        return checked(work, manifest, "runs/" + original[len(prefix):], expected)
    if name == "fstat":
        native = report["native"]
        obj = bound(native["path"])
        lib = checked(work, manifest, "runs/fstat/fstat.so")
        assert identity(lib)["sha256"] == native["shared_sha256"]
        assert native["empty_PATH_identical_compiles"] == 2
        for number in (0, 1):
            stdout = checked(work, manifest, f"runs/fstat/fstat.compile-{number}.stdout")
            assert stdout.read_bytes() == obj.read_bytes()
        assert native["linked_and_loaded_text_identical"] and native["no_undefined_symbols"]
    else:
        row = report["compiled_build_report"]
        built_path = bound(row["path"], row)
        built = read_json(built_path.read_bytes())
        assert built == report["compiled_build"]
        assert checked(work, manifest, f"runs/{name}/frozen-build-report.json").read_bytes() == built_path.read_bytes()
        row = report["executed_native"]["object"]
        obj = bound(row["path"], row)
        row = report["executed_native"]["shared_library"]
        lib = bound(row["path"], row)
        for row in report["frozen_native_files"].values():
            bound(row["path"], row)
        native = built["objects"]["path_stat" if name == "path-stat" else "newfstatat"]
        for row in native["compile_outputs"]:
            assert bound(row["path"], row).read_bytes() == obj.read_bytes()
        gate = built["graph"]["prelink"]
        assert tuple(gate[key] for key in ("objects", "records", "relocations", "object_capacity", "code")) == (1, 1, 0, 24, 0)
        for row in built["gate_files"].values():
            bound(row["path"], row)
        assert report["executed_native"]["object_linked_loaded_text_equal"]
        for key in ("trace", "root_blobs"):
            if key in report:
                row = report[key]
                bound(row["path"], row)
    text = parser(obj.read_bytes())["sections"][".text"]["data"]
    assert text == parser(lib.read_bytes())["sections"][".text"]["data"]
    assert native["text_bytes"] == len(text) and native["text_sha256"] == sha(text)
    assert native["object_sha256"] == identity(obj)["sha256"]
    return dict(object=identity(obj), shared_library=identity(lib),
        text_bytes=len(text), text_sha256=sha(text), compile_output_copies_equal=True,
        object_and_linked_text_equal=True,
        loaded_text_evidence="retained original runtime observation")

def replay(work, manifest, package, controls):
    check_package(package)
    reports = {}
    for name in NAMES:
        row = package["reports"][name]
        reports[name] = read_json(checked(work, manifest, row["member"], row).read_bytes())
        check_report(name, reports[name])
    jobs = check_receipts(work, manifest, package)
    frozen, bindings = restore(work, manifest, package)
    events = []
    def audit(event, args):
        if event == "ctypes.dlopen":
            events.append(dict(event=event, library=args[0]))
            assert args[0] is None, "saved replay may not load a native payload"
        assert event not in ("subprocess.Popen", "os.system", "os.exec",
            "os.posix_spawn", "os.fork", "os.forkpty"), event
    sys.addaudithook(audit)
    sys.path[:0] = [str(frozen / "tests"), str(frozen / "tools")]
    modules = {name: importlib.import_module("test_x86_vfs_" + name.replace("-", "_")) for name in NAMES}
    for name, module in modules.items():
        assert Path(module.__file__).resolve() == (frozen / ("tests/test_x86_vfs_" + name.replace("-", "_") + ".py")).resolve()
    results, objects, first = {}, {}, None
    for name in NAMES:
        report, module = reports[name], modules[name]
        objects[name] = check_objects(work, manifest, package, name, report, module.elf)
        trace = checked(work, manifest, f"runs/{name}/calls.jsonl.gz")
        if name == "fstat":
            results[name] = fstat_replay(module, trace, report)
            continue
        assert module.pure_preflight() == report["pure_preflight"]
        if name == "path-stat":
            result = module.replay_trace(trace)
            count = 0
            with gzip.open(trace, "rt", encoding="utf-8") as stream:
                for index, (case, line) in enumerate(itertools.zip_longest(module.cases(), stream)):
                    assert case is not None and line is not None
                    row = read_json(line)
                    check_row(module, row, case, index)
                    if first is None:
                        first = row, case
                    count += 1
            assert count == COUNTS[name]
        else:
            result = module.replay_trace(trace, checked(work, manifest, f"runs/{name}/roots.jsonl.gz"))
        assert result == report["trace_replay"]
        for key in ("groups", "signed_status_counts", "phases", "publications", "refusals",
                    "exact_root_bytes_compared", "canary_bytes_compared", "output_structure_bytes_compared"):
            assert result[key] == report["campaign"][key]
        results[name] = dict(result, authored_case_order_checked=True)
    rejected = []
    if controls:
        row, case = first
        trials = {
            "wrong-index": lambda x: x.update(index=1),
            "wrong-label": lambda x: x.update(label="changed"),
            "wrong-result": lambda x: x.update(raw_return=1),
            "missing-root": lambda x: x["after"].pop(),
            "changed-output-byte": lambda x: x["after"].__setitem__(1, "00" + x["after"][1][2:]),
            "changed-canary": lambda x: x["canaries_after"].__setitem__(0, "00" * 32)}
        for label, change in trials.items():
            altered = copy.deepcopy(row)
            change(altered)
            try:
                check_row(modules["path-stat"], altered, case, 0)
            except (AssertionError, KeyError, ValueError):
                rejected.append(label)
            else:
                raise AssertionError(("saved control accepted", label))
        for label, change in {
            "inflated-count": lambda x: x["trace_calls"].__setitem__("fstat", 5921),
            "invented-guest": lambda x: x["scope"].__setitem__("guest_executions", 1),
            "invented-adoption": lambda x: x["scope"].__setitem__("default_runtime_adopted", True)}.items():
            altered = copy.deepcopy(package)
            change(altered)
            try:
                check_package(altered)
            except AssertionError:
                rejected.append(label)
            else:
                raise AssertionError(("claim control accepted", label))
    origins = {}
    for name, module in list(sys.modules.items()):
        filename = getattr(module, "__file__", None)
        if not filename:
            continue
        path = Path(filename).resolve()
        if path == Path(__file__).resolve():
            continue
        assert not path.is_relative_to(Path(package["source_root"])), ("live repository import", filename)
        if path.is_relative_to(frozen):
            relative = str(path.relative_to(frozen))
            expected = bindings["files"][relative]["original"]
            assert identity(path) == {key: expected[key] for key in ("bytes", "sha256")}
            origins[name] = relative
    for relative, row in bindings["files"].items():
        assert identity(frozen / relative) == {key: row["original"][key] for key in ("bytes", "sha256")}
    return dict(status="PASS", campaigns=results, objects=objects, jobs=jobs,
        trace_records=sum(x["records"] for x in results.values()), module_origins=origins,
        loader_events=events, rejected_controls=rejected, restored_source_files=len(bindings["files"]),
        same_original_oracle_replay=True, independent_semantic_oracle=False,
        original_producer_verifier_rerun=False, additional_native_calls=0,
        guest_executions=0, new_compilations=0, default_runtime_adopted=False,
        runtime_qualified=False, full_linux_acceptance="HOLD")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--controls", action="store_true")
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    assert not args.output.exists()
    result = dict(schema=SCHEMA + ".replay", status="FAIL")
    try:
        with tempfile.TemporaryDirectory(prefix="vfs-stat-replay-", dir=args.output.parent) as temporary:
            work = Path(temporary)
            manifest, proof = unpack(args.archive, args.sha256, work)
            package = read_json(checked(work, manifest, "PACKAGE.json").read_bytes())
            result["archive_readback"] = proof
            result["saved_replay"] = replay(work, manifest, package, args.controls)
            result.update(status="PASS", additional_native_calls=0, new_compilations=0,
                          guest_executions=0, full_linux_acceptance="HOLD")
    except BaseException as error:
        result["error"] = repr(error)
        raise
    finally:
        with args.output.open("x") as output:
            json.dump(result, output, sort_keys=True, indent=2)
            output.write("\n")
    print(json.dumps(dict(status=result["status"], output=str(args.output),
        trace_records=result.get("saved_replay", {}).get("trace_records"),
        additional_native_calls=0), sort_keys=True))

if __name__ == "__main__":
    main()
