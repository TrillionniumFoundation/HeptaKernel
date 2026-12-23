#!/usr/bin/env python3
"""Pure-I/O capsule of completed scalar preparation/build/host/saved evidence."""
from __future__ import annotations
from collections import Counter
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import stat
import struct
import sys
import tarfile
import traceback

assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
assert not sys.flags.optimize and __debug__
B = Path("/home/qian-qi/.heptakernel-active-6caa/linux-ktime-scalars-native-desktop-r1")
N = Path("/home/qian-qi/.heptakernel-active-6caa/linux-ktime-scalars-native-preparation-r1")
E = Path("/home/qian-qi/.heptakernel-active-6caa/linux-ktime-scalars-ordinary-native-evidence-r1")
O = E / "publication-r1"
PREFIX = "validation/native-linux-ktime-scalars-v1-20261223/ordinary-r1"
SOURCE_COMMIT = "6d136a3549355c0a262fbb21dc8e2fb3aad47f1c"
CATALOG_COMMIT = "7d9d67f442e20206b3ea27f73f6c231ee764ff47"
MASK = (1 << 64) - 1
FORBIDDEN = {"subprocess.Popen", "ctypes.dlopen", "ctypes.call_function",
             "os.system", "os.fork", "os.forkpty", "os.posix_spawn", "os.posix_spawnp",
             "os.exec", "os.spawn", "os.spawnv", "os.spawnve", "os.spawnvp", "os.spawnvpe",
             "socket.__new__", "socket.connect", "socket.getaddrinfo"}
forbidden_events = []
def barrier(event, args):
    if event in FORBIDDEN:
        forbidden_events.append(event)
        raise AssertionError(("Pure packaging refuses execution/network", event))
sys.addaudithook(barrier)

def digest(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def read_file(path, expected=None):
    path = Path(path)
    assert path.is_absolute() and path.resolve(strict=True) == path, str(path)
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and not path.is_symlink(), str(path)
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    assert all(getattr(before, key) == getattr(after, key) for key in fields), str(path)
    row = {**digest(raw), "mode": stat.S_IMODE(before.st_mode)}
    assert row["bytes"] == before.st_size
    if expected is not None:
        for key in ("bytes", "sha256", "git_blob", "mode"):
            if key in expected:
                assert row[key] == expected[key], (str(path), key, row[key], expected[key])
    return raw, row

def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()

def save(path, value):
    path = Path(path)
    assert not path.exists(), str(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = value if isinstance(value, bytes) else encoded(value)
    path.write_bytes(raw)
    path.chmod(0o644)
    assert path.read_bytes() == raw
    return read_file(path)[1]

def load_json(path, expected=None):
    return json.loads(read_file(path, expected)[0])

def inventory(root):
    root = Path(root)
    assert root.is_dir() and root.resolve(strict=True) == root
    result = {}
    for path in sorted(root.rglob("*")):
        status = path.lstat()
        assert not stat.S_ISLNK(status.st_mode), str(path)
        if stat.S_ISDIR(status.st_mode):
            continue
        assert stat.S_ISREG(status.st_mode), str(path)
        result[path.relative_to(root).as_posix()] = read_file(path)[1]
    return result

def mcp_data(response):
    assert response["isError"] is False
    texts = [row["text"] for row in response["content"] if row["type"] == "text"]
    assert len(texts) == 1
    return json.loads(texts[0])

def check_process(record, label, job_id, stream_sizes, expected_request):
    if label == "preparation":
        start = mcp_data(record["original_start_response"])
        status = mcp_data(record["original_authoritative_status_response"])
        streams = mcp_data(record["original_complete_stream_response"])
    else:
        start = mcp_data(record["start"])
        status = mcp_data(record["authoritative_status"])
        streams = mcp_data(record["complete_streams"])
    request = record["request"]
    assert request == expected_request
    assert start["job"]["id"] == status["job_id"] == streams["job_id"] == job_id
    assert start["job"]["idempotency_key"] == request["idempotency_key"]
    assert start["job"]["args"] == request["args"]
    assert start["job"]["executable"] == request["executable"]
    assert start["job"]["cwd"] == request["cwd"]
    assert start["job"]["launch_state"] == "launched" and start["launch"]["ok"] is True
    assert start["reused"] is False and start["local_record_pending"] is False
    assert status["state"] == "succeeded" and status["exit_code"] == 0
    for key in ("output_complete", "output_durable", "terminal_publication_confirmed"):
        assert status[key] is True, (label, key)
    for key in ("timed_out", "cancelled", "automatic_retry"):
        assert status[key] is False, (label, key)
    for channel, expected_size in zip(("stdout", "stderr"), stream_sizes):
        part = streams[channel]
        raw = bytes.fromhex(part["bytes_hex"])
        assert raw == part["text"].encode()
        assert part["offset"] == 0 and part["eof"] is True
        assert part["size"] == part["next_offset"] == len(raw) == expected_size
        assert status["log_bytes"][channel] == {"seen": expected_size, "stored": expected_size}
        assert status["log_synced"][channel] is True
        assert status["log_truncated"][channel] is False and status["log_errors"][channel] is None
    return {"job_id": job_id, "exit_code": 0, "stdout_bytes": stream_sizes[0],
            "stderr_bytes": stream_sizes[1], "complete_original_streams": True,
            "terminal_publication_confirmed": True, "idempotency_key": request["idempotency_key"],
            "request": request}

def sections(raw):
    assert raw[:6] == b"\x7fELF\x02\x01"
    offset = struct.unpack_from("<Q", raw, 40)[0]
    size, count, names_index = struct.unpack_from("<HHH", raw, 58)
    assert size == 64 and count > 0 and names_index < count
    assert offset + count * size <= len(raw)
    headers = [struct.unpack_from("<IIQQQQIIQQ", raw, offset + index * size) for index in range(count)]
    names_row = headers[names_index]
    names = raw[names_row[4]:names_row[4] + names_row[5]]
    assert len(names) == names_row[5]
    result = {}
    for row in headers:
        name = names[row[0]:names.index(b"\0", row[0])].decode()
        assert name not in result
        if row[1] != 8:
            assert row[4] + row[5] <= len(raw)
        result[name] = {"type": row[1], "flags": row[2], "address": row[3],
                        "offset": row[4], "bytes": row[5],
                        "data": raw[row[4]:row[4] + row[5]] if row[1] != 8 else b""}
    return result

members = {}
payload = {}
by_original = {}
def add_file(member, path, expected=None):
    pure = PurePosixPath(member)
    assert not pure.is_absolute() and ".." not in pure.parts and member.startswith("payload/")
    path = Path(path)
    raw, row = read_file(path, expected)
    original = str(path)
    if original in by_original:
        old = by_original[original]
        assert members[old] == {"original_path": original, **row}
        assert payload[old] == raw
        return old
    assert member not in members
    members[member] = {"original_path": original, **row}
    payload[member] = raw
    by_original[original] = member
    assert sum(item["bytes"] for item in members.values()) <= 256 * 1024 * 1024
    return member

def add_tree(prefix, root, expected_inventory):
    for rel, row in sorted(expected_inventory.items()):
        add_file(prefix + "/" + rel, Path(root) / rel, row)

report = {"schema": "heptakernel.ktime-scalars-ordinary-capsule-pack.v1",
          "status": "FAIL", "scope": "Pure byte/mode/JSON archival and consistency readback only.",
          "new_project_imports": 0, "new_tests": 0, "new_compilers": 0, "new_decoders": 0,
          "new_gate_calls": 0, "new_subject_loads": 0, "new_subject_calls": 0,
          "new_privileged_executions": 0, "new_guest_executions": 0,
          "publication_prefix": PREFIX}
assert not O.exists(), str(O)
O.mkdir()
try:
    before_b = inventory(B)
    before_n = inventory(N)
    prep_path = B / "preparation-r1/report.json"
    prep = load_json(prep_path, {"bytes": 143771,
        "sha256": "2e6a398742802d99c7ae099f8d798a953eefcd52207b7a0722e4971998615e60",
        "git_blob": "5de7bfdb16d9ce020c2fb31f84cb8fbdfba292b8", "mode": 0o600})
    inputs = load_json(B / "preparation-r1/source-tool-inputs.json", {"git_blob": "310898443938c4e75a2c3f5c692aec67296553a6"})
    future = load_json(B / "preparation-r1/future-exact-requests.json", {"git_blob": "a5cecd3e61a40d9e403af60fabe05f2367097e99"})
    original_requests = load_json(N / "exact-requests.json", {"git_blob": "e6d984f1b591dd3b79b7e701fa535aa2f320e5f9"})
    assert future == original_requests["future_after_separate_root_review"]
    assert prep["status"] == "PREPARED_ONLY_NO_PROJECT_EXECUTION"
    assert prep["native_source_count"] == prep["physical_source_files"] == 94
    assert prep["qualification_tool_file_count"] == 9 and prep["parsed_python_count"] == 50
    assert prep["all_original_and_staged_bytes_modes_unchanged"] is True
    assert prep["actual_forbidden_events"] == [] and prep["new_project_imports"] == 0
    assert len(prep["actual_original_file_reads"]) == 111
    assert len(prep["full_author_data_pins"]) == 13 and len(prep["native_data_reader_pins"]) == 3
    assert len(prep["unchanged_seed_function_receipts"]) == 4
    assert set(inputs["sources"]) == set(prep["source_inputs"]) == set(prep["complete_declared_paths"])
    assert set(inputs["tools"]) == set(prep["qualification_tool_files"])
    build_path = B / "build-r1/report.json"
    host_path = B / "host-r1/report.json"
    saved_path = B / "replay-r1/report.json"
    build = load_json(build_path, {"bytes": 56534,
        "sha256": "90b267613b51d8d113a4c07f635ceedf9951e1e65be05433b94e682c07a27626",
        "git_blob": "a1b9803ac78e27f42bc731e8840c36851c59007c", "mode": 0o600})
    host = load_json(host_path, {"bytes": 2486,
        "sha256": "93f1f3e5f52f43ec06adc8e48dd731abc708857cab0513941f6b56d46703d4df",
        "git_blob": "f648bf9eb8e8a3ca90e05975192a5a749bcca0f1", "mode": 0o600})
    saved = load_json(saved_path, {"bytes": 448,
        "sha256": "6edd90011e344e88290070c0043be1e6a24eda6d4187e86b157292cbce38577a",
        "git_blob": "e4b830fd710f4cc97151f31221276ed69a68a92e", "mode": 0o600})
    assert build["schema"] == "heptakernel.linux-time64-native-build.v2"
    assert build["status"] == "COMPILED" and build["component"] == "ktime_scalars"
    assert build["completed_subject_compiles"] == 2 and build["native_admission_gate_calls"] == 1
    assert build["subject_calls"] == build["subject_library_loads"] == build["subject_library_load_attempts"] == 0
    assert build["guest_executions"] == 0 and build["full_linux_acceptance"] == "HOLD"
    assert len(build["source_inputs"]) == 94 and set(build["source_inputs"]) == set(inputs["sources"])
    assert len(build["artifact_files"]) == 28
    assert len(inputs["tools"]) == 9
    for rel, row in inputs["sources"].items():
        source_raw, source_row = read_file(B / "HeptaKernel" / rel, row)
        saved_raw, saved_row = read_file(B / "build-r1/inputs" / rel, row)
        assert source_raw == saved_raw and source_row == saved_row
        assert {key: source_row[key] for key in ("bytes", "mode", "sha256")} == {
            key: build["source_inputs"][rel][key] for key in ("bytes", "mode", "sha256")}
    for rel, row in inputs["tools"].items():
        read_file(B / "qualified-tools" / rel, row)
    for rel, row in build["artifact_files"].items():
        assert Path(row["path"]) == B / "build-r1" / rel
        read_file(row["path"], row)
    assert read_file(B / "HeptaKernel/tests/linux_time64_native.py")[1]["git_blob"] == "31c4ea356b94cd689dd6b0deacf9c987c5518116"
    assert read_file(B / "HeptaKernel/tests/linux_time64_native_static.py")[1]["git_blob"] == "f35fbd365b74aee64bee537506972db2cf6636d0"
    assert read_file(B / "HeptaKernel/src/linux_ktime_scalars_v1.hepta")[1]["git_blob"] == "e7725df0953c87efdb0219b11d1d778c532d70e6"
    abi = build["static_object"]["abi"]
    assert len(abi) == build["export_count"] == 9
    exports = {row["name"]: len(row["parameters"]) for row in abi}
    assert len(exports) == 9 and Counter(exports.values()) == {1: 4, 2: 5}
    assert all(row["parameters"] == [1] * exports[row["name"]] and
               row["result"] == 1 and row["effects"] == 0 and row["contract"] == 1 and
               row["register_words"] == exports[row["name"]] and row["calls"] == 0 and row["kind"] == 2
               for row in abi)
    prelink, linked = build["graph"]["prelink"], build["graph"]["linked"]
    assert (prelink["objects"], prelink["records"], prelink["relocations"], prelink["code"]) == (1, 9, 0, 0)
    assert prelink["linux_memfd_seals"] == 15 and prelink["complete_readonly_input_unchanged"] is True
    assert linked["subject_library_loaded"] is False and linked["subject_entry_calls"] == 0
    assert linked["undefined_symbols"] == [] and len(linked["bindings"]) == 1
    assert linked["bindings"][0]["relocations"] == []
    observation = build["static_load_observation"]
    assert observation["status"] == "PASS" and observation["subject_load_attempts"] == 0
    assert observation["forbidden_load_events"] == observation["observer_errors"] == []
    assert observation["library_load_events"] == [str(B / "build-r1/admission/gate.so"), None]
    for index in range(2):
        command = load_json(B / f"build-r1/objects/compile-{index}.json")
        assert command["argv"] == [build["compilers"]["disjoint"]["path"]]
        assert command["returncode"] == 0 and command["empty_PATH"] is True
        assert read_file(B / f"build-r1/objects/compile-{index}.stdin")[0] == read_file(B / "HeptaKernel/src/linux_ktime_scalars_v1.hepta")[0]
        assert read_file(B / f"build-r1/objects/compile-{index}.stdout")[0] == read_file(build["object"]["path"])[0]
        assert read_file(B / f"build-r1/objects/compile-{index}.stderr")[0] == b""
    decoder_record = load_json(B / "build-r1/decoder/objdump.json")
    assert decoder_record["returncode"] == 0 and decoder_record["argv"][0] == build["decoder"]["path"]
    assert read_file(B / "build-r1/decoder/objdump.stderr")[0] == b""
    link_report = load_json(B / "build-r1/admission/static-link-report.json")
    assert link_report["linked"] == linked and link_report["prelink"] == prelink
    assert link_report["status"] == "STATIC_LINKED" and link_report["subject_entry_calls"] == 0
    assert len(link_report["commands"]) == 2
    assert all(row["returncode"] == 0 for row in link_report["commands"])
    assert link_report["commands"][0]["arguments"][1:8] == [
        "-shared", "--no-undefined", "-Bsymbolic", "--hash-style=gnu", "-z", "noexecstack", "-o"]
    object_raw = read_file(build["object"]["path"], build["object"])[0]
    library_raw = read_file(build["library"]["path"], build["library"])[0]
    object_sections, linked_sections = sections(object_raw), sections(library_raw)
    for name, size in ((".text", 1464), (".hia.abi", 2912)):
        assert object_sections[name]["bytes"] == linked_sections[name]["bytes"] == size
        assert object_sections[name]["data"] == linked_sections[name]["data"]
    for collection in (object_sections, linked_sections):
        assert not [row for row in collection.values() if row["type"] in (4, 9) and row["bytes"]]
    stack = build["stack"]
    assert stack["standalone_only"] is True and stack["fixed_stack_bytes"] == 65536
    assert set(stack["exports"]) == set(exports)
    for row in stack["exports"].values():
        assert row["required_stack_bytes"] == 3 * (row["body_bytes"] + 8) + 4096
        assert row["required_stack_bytes"] <= 65536
    assert stack["maximum_required_stack_bytes"] == max(row["required_stack_bytes"] for row in stack["exports"].values()) == 6496
    assert host["schema"] == "heptakernel.linux-time64-native-host.v2" and host["status"] == "PASS"
    assert host["component"] == "ktime_scalars" and host["case_count"] == host["completed_calls"] == 14092
    assert host["alignments"] == [0] and host["native_library_loads"] == 1
    assert host["complete_root_and_guard_bytes_compared"] == host["guest_executions"] == 0
    assert host["syscall_complete"] is False and host["default_runtime_integrated"] is False
    assert host["full_linux_acceptance"] == "HOLD"
    read_file(host["build_report"]["path"], host["build_report"])
    assert Path(host["build_report"]["path"]) == build_path
    assert host["loaded"]["sealed_input"] is True
    assert host["loaded"]["text_bytes"] == 1464
    assert host["loaded"]["text_sha256"] == digest(linked_sections[".text"]["data"])["sha256"]
    assert host["loaded"]["text_address"] == host["loaded"]["load_base"] + linked_sections[".text"]["address"]
    assert host["loaded"]["function_addresses"] == {
        name: host["loaded"]["load_base"] + row["address"]
        for name, row in linked["bindings"][0]["exports"].items()}
    assert saved["status"] == "SAVED_READBACK" and saved["rechecked_calls"] == 14092
    assert all(saved[key] == 0 for key in ("new_compilers", "new_decoders", "new_library_loads", "new_subject_calls"))
    assert saved["full_linux_acceptance"] == "HOLD"
    read_file(saved["original_report"]["path"], saved["original_report"])
    assert Path(saved["original_report"]["path"]) == host_path
    for rel, row in host["artifact_files"].items():
        assert Path(row["path"]) == B / "host-r1" / rel
        read_file(row["path"], row)
    # JSON uses Python arbitrary-precision integers. Original JSONL bytes are copied unchanged.
    observations_raw = read_file(B / "host-r1/observations.jsonl")[0]
    journal_raw = read_file(B / "host-r1/journal.jsonl")[0]
    observations = [json.loads(line) for line in observations_raw.splitlines()]
    journal = [json.loads(line) for line in journal_raw.splitlines()]
    assert len(observations) == 14092 and len(journal) == 28184
    counts, argument_words = Counter(), 0
    identities = set()
    for index, row in enumerate(observations):
        assert set(row) == {"alignment", "arguments", "entry", "id", "result", "roots"}
        assert row["alignment"] == 0 and row["roots"] == [] and row["entry"] in exports
        assert type(row["result"]) is int and 0 <= row["result"] <= MASK
        assert len(row["arguments"]) == exports[row["entry"]]
        for item in row["arguments"]:
            assert set(item) == {"word"} and type(item["word"]) is int and 0 <= item["word"] <= MASK
            argument_words += 1
        entry = {key: row[key] for key in ("id", "entry", "alignment")}
        assert journal[2 * index] == {**entry, "event": "started"}
        assert journal[2 * index + 1] == {**entry, "event": "returned"}
        identity = (row["id"], row["entry"], row["alignment"])
        assert identity not in identities
        identities.add(identity)
        counts[row["entry"]] += 1
    assert dict(counts) == host["calls_by_export"]
    assert all(counts[name] == (223 if words == 1 else 2640) for name, words in exports.items())
    assert argument_words == 27292
    process_specs = [
        ("preparation", "preparation-original-command-records.json", "1a2a2cc1859-d253-12d3b", (277, 0),
         "a31e4f343cc1a050cfa1e80d5415885c678605b4", original_requests["preparation"]),
        ("build", "build-original-command-records.json", "1a2a2d0bb7a-d253-12db0", (105, 0),
         "f12d335c1c0a7ec6c82570b1a3127c1f79dade16", future["build"]),
        ("host", "host-original-command-records.json", "1a2a2d4c64a-d253-12e26", (108, 0),
         "deaf357e3ed5b7624d4857ebe6d9e99b6e4df84f", future["run"]),
        ("saved", "saved-original-command-records.json", "1a2a2d6d6d7-d253-12e48", (112, 0),
         "746c9de34bfbd6380dbb554580b6e8f1ca766ada", future["verify"]),
    ]
    processes = {}
    for label, filename, job_id, stream_sizes, git, request in process_specs:
        record = load_json(N / filename, {"git_blob": git})
        processes[label] = check_process(record, label, job_id, stream_sizes, request)
    binary_originals = load_json(N / "build-binary-readback-original-responses.json",
                                {"git_blob": "a56a3e2240f290638fdb4d6ebe3d574819ba386c"})
    import base64
    for name, expected_raw in (("object", object_raw), ("library", library_raw)):
        original = mcp_data(binary_originals[name + "_original_response"])
        assert original["offset"] == 0 and original["eof"] is True
        assert base64.b64decode(original["data_base64"], validate=True) == expected_raw
        assert original["next_offset"] == original["size"] == len(expected_raw)
    add_tree("payload/cohort", B, before_b)
    add_tree("payload/preparation-driver-and-original-receipts", N, before_n)
    origin_mapping = {}
    for index, (path, row) in enumerate(sorted(prep["actual_original_file_reads"].items())):
        member = add_file(f"payload/preparation-original-inputs/{index:03d}/{Path(path).name}", path, row)
        origin_mapping[path] = member
    system_tool_mapping = {}
    system_tools = {"decoder": build["decoder"], **link_report["tools"]}
    for label, row in sorted(system_tools.items()):
        member = add_file("payload/system-tools/" + label + "/" + Path(row["path"]).name, row["path"], row)
        system_tool_mapping[label] = {"member": member, **row}
    for name in ("pack.py", "exact-pack-request.json"):
        add_file("payload/packaging/" + name, E / name)
    assert inventory(B) == before_b and inventory(N) == before_n
    for member, row in members.items():
        raw, current = read_file(row["original_path"], row)
        assert raw == payload[member]
    assert forbidden_events == []
    loaded_project_modules = {
        name: str(Path(module.__file__).resolve()) for name, module in tuple(sys.modules.items())
        if getattr(module, "__file__", None) and (
            Path(module.__file__).resolve().is_relative_to(B / "HeptaKernel") or
            Path(module.__file__).resolve().is_relative_to(N))}
    assert loaded_project_modules == {}
    source_lineage = {
        "published_commit": SOURCE_COMMIT,
        "prefix": "validation/linux-time64-native-static-admission-20261223/ktime-scalars-integration-r9",
        "archive_git_blob": "643a2bb906eea1b782dc0bfe6c4e9557e41cfaf6",
        "archive_bytes": 752436,
        "archive_sha256": "1f5e3c4e19f469076f5495b578045815f90e25b9429aff3b512a0c804d3b02df",
        "manifest_git_blob": "1b6756ebbd587bffdccf8abe39c1c4b9ff72700a",
        "scope": "Already-published R1 failure and R2 35+14 source/model success; not reexecuted here.",
        "retained_source_control_reports": prep["source_control_lineage"]}
    summary = {
        "schema": "heptakernel.ktime-scalars-ordinary-native-summary.v1",
        "status": "PASS", "component": "ktime_scalars",
        "source_commit": SOURCE_COMMIT,
        "catalog_commit": CATALOG_COMMIT,
        "catalog_scope": "Historical module discovery catalog; not a claim about latest main.",
        "native_runner_git": "31c4ea356b94cd689dd6b0deacf9c987c5518116",
        "static_helper_git": "f35fbd365b74aee64bee537506972db2cf6636d0",
        "hia_git": "e7725df0953c87efdb0219b11d1d778c532d70e6",
        "abi_git": "db53b63968888966b05b504a4b0081ac9ae5b19f",
        "source_preparation": {
            "declared_and_physical_sources": 94, "parsed_python_sources": 50,
            "qualified_tool_files": 9, "original_file_reads": 111,
            "author_data_pins": 13, "component_reader_data_paths": 3,
            "complete_unchanged_seed_functions": 4,
            "new_project_imports": 0, "new_tests": 0, "new_machine_execution": 0,
            "all_original_and_staged_bytes_modes_unchanged": True,
            "available_pool_count_not_executed_closure": 159},
        "ordinary_build": {
            "completed_subject_compiles": 2, "core_gate_compiles": 1,
            "native_admission_gate_calls": 1, "decoder_processes": 1,
            "subject_library_load_attempts": 0, "subject_library_loads": 0, "subject_calls": 0,
            "ordinary_gate_library_loads": 1, "standard_none_load_events": 1,
            "objects": 1, "abi_records": 9, "exports": 9, "imports": 0, "relocations": 0,
            "metadata_bytes": 2912, "text_bytes": 1464,
            "complete_object_and_linked_text_and_metadata_equal": True,
            "object": build["object"], "library": build["library"],
            "stack": stack, "prior_tool_qualification_not_recounted": True,
            "gate_command_record_scope": "Frozen helper retains gate HIA/stdout/stderr/object and admitted prelink receipt; it emits no standalone gate compiler argv JSON."},
        "host": {
            "case_count": 14092, "completed_calls": 14092, "alignments": [0],
            "calls_by_export": dict(counts), "subject_library_loads": 1,
            "sealed_complete_text_binding": host["loaded"],
            "buffer_roots": 0, "complete_root_and_guard_bytes_compared": 0,
            "observations": 14092, "journal_events": 28184,
            "argument_u64_words": argument_words, "return_u64_words": 14092,
            "all_words_preserved_as_python_integers": True,
            "original_jsonl_bytes_reserialized": False},
        "saved": {
            "rechecked_calls": 14092, "new_compilers": 0, "new_decoders": 0,
            "new_gate_calls": 0, "new_subject_loads": 0, "new_subject_calls": 0,
            "gate_zero_basis": "Frozen verify path under no_execution; no build or gate invocation."},
        "original_reports": {label: {"path": str(path), **read_file(path)[1]}
            for label, path in (("preparation", prep_path), ("build", build_path), ("host", host_path), ("saved", saved_path))},
        "original_processes": processes,
        "source_lineage": source_lineage,
        "ci_context": {
            "run_id": 51327012027, "status_at_root_readonly_query": "completed",
            "conclusion_at_root_readonly_query": "cancelled", "job_count": 0,
            "ci_execution_pass_claimed": False, "team_manual_dispatch_rerun_cancel": False},
        "scope": {
            "supplied_u64_value_operations_only": True, "buffer_roots": 0,
            "clock_hardware_access": False, "syscall_complete": False,
            "default_runtime_integrated": False, "privileged_executions": 0,
            "guest_executions": 0, "full_linux_acceptance": "HOLD",
            "paused_harnesses_accessed": False,
            "no_optional_subject_or_model_reruns": True},
        "packaging": {
            "new_project_imports": 0, "new_tests": 0, "new_compilers": 0, "new_decoders": 0,
            "new_gate_calls": 0, "new_subject_loads": 0, "new_subject_calls": 0,
            "new_guest_executions": 0,
            "consistency_only": "JSONL identities, exact u64 range/arity, paired journals and report counts; no new oracle evaluation."}}
    manifest = {
        "schema": "heptakernel.ktime-scalars-ordinary-native-capsule.v1",
        "publication_prefix": PREFIX, "original_cohort_root": str(B), "original_metadata_root": str(N),
        "source_commit": SOURCE_COMMIT, "historical_catalog_commit": CATALOG_COMMIT,
        "all_completed_cohort_raw_data_included": True, "external_new_cohort_raw_data": [],
        "source_control_history": source_lineage,
        "files": dict(sorted(members.items())),
        "preparation_original_input_member_mapping": origin_mapping,
        "system_tools": system_tool_mapping,
        "physical_counts": {"source_files": 94, "qualified_tool_files": 9,
                            "system_tool_files": len(system_tools), "cohort_files": len(before_b),
                            "preparation_driver_and_receipt_files": len(before_n),
                            "preparation_original_input_paths": len(origin_mapping)},
        "payload_members": len(members), "payload_bytes": sum(row["bytes"] for row in members.values()),
        "archive_member_count_including_manifest": len(members) + 1,
        "original_path_mode_and_full_bytes_preserved": True,
        "manifest_member_mode": 0o644,
        "tar_owner_and_timestamp_normalized": True,
        "generated_pack_terminal_records_are_published_after_archive": True}
    manifest_id = save(O / "manifest.json", manifest)
    manifest_raw = (O / "manifest.json").read_bytes()
    archive = O / "raw-evidence.tar.xz"
    assert not archive.exists()
    with tarfile.open(archive, "w:xz", format=tarfile.PAX_FORMAT, preset=6) as tar:
        first = tarfile.TarInfo("manifest.json")
        first.size, first.mode, first.mtime, first.uid, first.gid = len(manifest_raw), 0o644, 0, 0, 0
        first.uname = first.gname = ""
        tar.addfile(first, io.BytesIO(manifest_raw))
        for member, row in sorted(members.items()):
            item = tarfile.TarInfo(member)
            item.size, item.mode, item.mtime, item.uid, item.gid = row["bytes"], row["mode"], 0, 0, 0
            item.uname = item.gname = ""
            tar.addfile(item, io.BytesIO(payload[member]))
    archive.chmod(0o644)
    archive_id = read_file(archive)[1]
    seen = []
    total = 0
    with tarfile.open(archive, "r:xz") as tar:
        for item in tar:
            assert item.isfile() and not item.issym() and not item.islnk() and not item.sparse
            assert item.name not in seen
            seen.append(item.name)
            raw = tar.extractfile(item).read()
            if item.name == "manifest.json":
                assert len(seen) == 1 and raw == manifest_raw and item.mode == 0o644
                continue
            assert item.name in members
            row = members[item.name]
            assert item.size == row["bytes"] and item.mode == row["mode"]
            assert raw == payload[item.name]
            assert digest(raw) == {key: row[key] for key in ("bytes", "sha256", "git_blob")}
            original, current = read_file(row["original_path"], row)
            assert raw == original
            total += len(raw)
    assert set(seen) == {"manifest.json", *members}
    assert len(seen) == manifest["archive_member_count_including_manifest"]
    assert total == manifest["payload_bytes"]
    assert inventory(B) == before_b and inventory(N) == before_n
    assert forbidden_events == []
    readback = {
        "schema": "heptakernel.ktime-scalars-ordinary-native-capsule-readback.v1",
        "status": "PASS", "archive": {"path": str(archive), **archive_id},
        "manifest": {"path": str(O / "manifest.json"), **manifest_id},
        "archive_members": len(seen), "original_payload_paths": len(members), "payload_bytes": total,
        "all_member_bytes_modes_and_original_paths_equal": True,
        "source94_tool9_cohort_and_metadata_inventory_unchanged": True,
        "original_u64_jsonl_bytes_unchanged": True,
        "observations": len(observations), "paired_journal_events": len(journal),
        "new_project_imports": 0, "new_tests": 0, "new_machine_execution": 0,
        "forbidden_events": forbidden_events}
    readback_id = save(O / "readback.json", readback)
    summary["capsule"] = {"archive": archive_id, "manifest": manifest_id,
                          "members": len(seen), "payload_bytes": total,
                          "readback": readback_id}
    summary_id = save(O / "summary.json", summary)
    readme = (
        "# Ordinary supplied-value ktime scalar qualification\n\n"
        "The frozen eighth component passed one ordinary build, one 14,092-call host campaign, "
        "and one saved replay of those same 14,092 observations. The exact source checkpoint is "
        + SOURCE_COMMIT + ". The historical discovery catalog is " + CATALOG_COMMIT + ".\n\n"
        "The preparation measured 94 source inputs, 50 Python AST files, and nine complete qualified "
        "Core/Disjoint tool files. It read 111 original file paths, bound all 13 author data pins and "
        "three component-specific data paths, and preserved four original seed functions. Preparation "
        "did not import project code or run a test, compiler, gate, decoder, or subject.\n\n"
        "The build performed two identical subject compilations, one compilation of the unchanged "
        "ordinary cap24 admission gate, one gate call, and one decoder process. It admitted one object "
        "with nine u64 exports, nine ABI records, zero imports and relocations. Complete object/linked "
        "text is 1,464 bytes and complete metadata is 2,912 bytes, with exact byte equality. All nine "
        "exports satisfy the original 65,536-byte standalone stack policy; maximum required stack is "
        "6,496 bytes. Build load observation contains only the admission gate and the standard None "
        "initialization event. Subject library loads and calls during build are zero.\n\n"
        "The host campaign loaded the sealed subject library once and bound all nine export addresses "
        "to the full 1,464-byte loaded text. Four unary entries each completed 223 calls; five binary "
        "entries each completed 2,640. There is one alignment pass, zero buffer roots, and therefore "
        "zero root/canary bytes to compare. Raw u64 values are data, including values with their high "
        "bit set. The capsule preserves 14,092 observation rows, 28,184 started/returned journal rows, "
        "27,292 argument words, and 14,092 result words without reserializing either original JSONL.\n\n"
        "Saved replay rechecked all 14,092 observations and complete source/build bindings with zero "
        "new compilers, decoders, admission calls, library loads, or subject calls. The pack script "
        "performs file/JSON consistency checks only; it does not reevaluate the independent oracle.\n\n"
        "The original preparation, build, host, and replay requests, start responses, authoritative "
        "successful terminal statuses and complete stdout/stderr are retained as original MCP JSON "
        "strings. The extra complete binary_read responses for the object and linked library are also "
        "included. The unchanged gate helper retains its source/stdout/stderr/object and prelink receipt; "
        "it does not emit a separate gate compiler argv JSON, which is not reconstructed here. "
        "An early local request equality check rejected JSON property insertion order before "
        "any host dispatch; that bookkeeping record is preserved. The host process itself ran once.\n\n"
        "Earlier source R1 cache-probe refusal and source R2 35+14 success remain in the already-published "
        "source capsule under validation/linux-time64-native-static-admission-20261223/"
        "ktime-scalars-integration-r9. Their three R2 reports are copied here as preparation inputs; "
        "the earlier tests were not rerun or added to this native call count.\n\n"
        "This capsule includes complete source/tool snapshots, all build/host/saved files, preparation "
        "original inputs, the exact system ld/nm/objdump binaries, packaging source and request, and "
        "all raw command receipts. Every logical archive member was reread against its original full "
        "bytes and mode. Archive member count is " + str(len(seen)) + " and payload bytes are "
        + str(total) + ". Tar owner names and timestamps are normalized; content and file modes are "
        "preserved. The pack process terminal receipt is published separately after the archive exists.\n\n"
        "The latest recorded root query for workflow 51327012027 was completed/cancelled with zero "
        "jobs; no CI execution success is claimed and this team did not dispatch, rerun, or cancel it. "
        "This is a supplied-u64 value component. Hardware clocks, default runtime, syscall integration, "
        "privileged execution and guest qualification remain outside this result; full Linux acceptance "
        "remains HOLD.\n")
    readme_id = save(O / "README.md", readme.encode())
    report.update(status="PASS", archive=archive_id, manifest=manifest_id, readback=readback_id,
                  summary=summary_id, readme=readme_id, members=len(seen), payload_bytes=total,
                  original_processes=processes, declared_sources=94, qualified_tools=9,
                  observations=14092, journal_events=28184, complete_member_readback=True,
                  source_tool_bytes_modes_unchanged=True, forbidden_events=forbidden_events)
except BaseException as error:
    report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc(),
                  forbidden_events=forbidden_events)
    raise
finally:
    save(O / "pack-report.json", report)
print(json.dumps({"status": report["status"], "archive_bytes": report["archive"]["bytes"],
                  "members": report["members"], "payload_bytes": report["payload_bytes"],
                  "source_inputs": 94, "host_calls": 14092, "saved_calls": 14092,
                  "new_subject_calls": 0}, sort_keys=True))
