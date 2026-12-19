#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Independent saved-byte review only. No member is extracted or executed.
import base64
import binascii
import hashlib
import io
import json
import os
import pathlib
import signal
import stat
import struct
import sys
import zipfile
import zlib

ROOT = pathlib.Path("/workspace/scratch/8180d1087e74/source-review-02/provider-original-zip-custody-k-01")

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def ident_subset(row):
    return {key: row[key] for key in ("bytes", "sha256", "git_blob")}

def pairs_unique(pairs):
    result = {}
    for key, value in pairs:
        assert key not in result
        result[key] = value
    return result

def parse(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs_unique)

def read(path, bound=4 * 1024 * 1024):
    path = pathlib.Path(path)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        assert stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= bound
        raw = stream.read(bound + 1)
        after = os.fstat(stream.fileno())
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    assert all(getattr(before, x) == getattr(after, x) for x in fields)
    assert len(raw) == before.st_size
    return raw

def fresh(name, raw):
    target = ROOT / name
    with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(raw)
    assert read(target) == raw and stat.S_IMODE(target.stat().st_mode) == 0o600
    return identity(raw)

def safe_name(name):
    assert name and name.isascii() and len(name) <= 512
    assert not name.startswith("/") and "\\" not in name and "\0" not in name
    parts = name.split("/")
    assert all(x not in ("", ".", "..") for x in parts)
    assert all(all(c.isalnum() or c in "._-" for c in part) for part in parts)
    return name

assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
signal.signal(signal.SIGALRM, signal.SIG_DFL)
signal.setitimer(signal.ITIMER_REAL, 45.0)
config_raw = read(ROOT / "inputs.json")
config = parse(config_raw)
prior_root = pathlib.Path(config["prior_root"])
prior_ready_raw = read(config["prior_READY"]["path"])
assert identity(prior_ready_raw)["git_blob"] == config["prior_READY"]["git_blob"]
assert len(prior_ready_raw) == config["prior_READY"]["bytes"]
prior_ready = parse(prior_ready_raw)
assert prior_ready["status"] == "ORIGINAL_DATA_RECOVERY_VERIFIED"
prior, prior_ids = {}, []
for row in config["prior_files"]:
    raw = read(prior_root / row["name"])
    assert identity(raw) == ident_subset(row)
    prior[row["name"]] = raw
    prior_ids.append({"name": row["name"], **identity(raw)})
receipt = parse(prior["receipt.json"])
readback = parse(prior["readback-index.json"])
restore = parse(prior["readback/recovery/restore-report.json"])
ci = parse(prior["readback/ci-report.json"])
assert receipt["status"] == "ORIGINAL_DATA_RECOVERY_VERIFIED"
assert receipt["original"] == prior_ready["original"]
original = receipt["original"]
assert original["run_id"] == 50423282054 and original["job_id"] == 155578569878
assert original["run_attempt"] == 1 and original["head_sha"] == config["artifact"]["head_sha"]
assert original["run_status"] == original["job_status"] == "completed"
assert original["run_conclusion"] == original["job_conclusion"] == "success"
fresh_api_raw = read(ROOT / "fresh-artifact-api.json")
assert fresh_api_raw == prior["original-artifacts.json"]
api = parse(fresh_api_raw)
assert api["total_count"] == 1 and len(api["artifacts"]) == 1
artifact = api["artifacts"][0]
assert artifact["id"] == 17286762302 and artifact["name"] == config["artifact"]["name"]
assert artifact["size_in_bytes"] == 542147 and artifact["expired"] is False
assert artifact["workflow_run"]["id"] == 50423282054
assert artifact["workflow_run"]["head_sha"] == original["head_sha"]
assert artifact["workflow_run"]["head_branch"] == original["branch"]
assert artifact["workflow_run"]["repository_id"] == artifact["workflow_run"]["head_repository_id"] == 1459035565
archive = read(ROOT / "original-artifact.zip")
archive_id = identity(archive)
assert archive_id == ident_subset(config["artifact"])
assert artifact["digest"] == "sha256:" + archive_id["sha256"]
assert stat.S_IMODE((ROOT / "original-artifact.zip").stat().st_mode) == 0o600

# Account for the complete physical ZIP: one central directory, no prefix,
# gaps, trailing bytes, archive/member comments, ZIP64, encryption or aliases.
end_at = len(archive) - 22
end = struct.unpack_from("<4s4H2IH", archive, end_at)
signature, disk, directory_disk, entries_on_disk, entries, cd_bytes, cd_at, comment_bytes = end
assert signature == b"PK\x05\x06" and disk == directory_disk == 0
assert entries_on_disk == entries == 39 and comment_bytes == 0
assert cd_at + cd_bytes == end_at and 0 < cd_at < end_at
archive_view = zipfile.ZipFile(io.BytesIO(archive), "r")
infos = archive_view.infolist()
assert len(infos) == entries and archive_view.comment == b""
names = [safe_name(item.filename) for item in infos]
assert len(names) == len(set(names))
inventory = ci["output_inventory"]
assert inventory["file_count"] == len(inventory["files"]) == 38
expected_names = set(inventory["files"]) | {"ci-report.json"}
assert set(names) == expected_names and len(expected_names) == 39
assert sum(item.file_size for item in infos) == inventory["bytes"] + len(prior["readback/ci-report.json"])
assert sum(item.file_size for item in infos) <= 4 * 1024 * 1024
cd_cursor = cd_at
for item in infos:
    fields = struct.unpack_from("<4s6H3I5H2I", archive, cd_cursor)
    assert fields[0] == b"PK\x01\x02"
    assert fields[3] == item.flag_bits == 8 and fields[4] == item.compress_type == 8
    assert fields[7] == item.CRC and fields[8] == item.compress_size and fields[9] == item.file_size
    name_len, extra_len, member_comment_len = fields[10:13]
    assert extra_len == member_comment_len == fields[13] == 0
    name_raw = archive[cd_cursor + 46:cd_cursor + 46 + name_len]
    assert name_raw.decode("ascii") == item.filename
    assert fields[15] == item.external_attr and fields[16] == item.header_offset
    assert item.create_system == 3 and stat.S_ISREG(item.external_attr >> 16)
    assert stat.S_IMODE(item.external_attr >> 16) == 0o600 and not item.is_dir()
    assert item.file_size <= 2 * 1024 * 1024 and item.compress_size <= len(archive)
    cd_cursor += 46 + name_len
assert cd_cursor == end_at
members, member_rows = {}, []
cursor = 0
for item in sorted(infos, key=lambda value: value.header_offset):
    assert item.header_offset == cursor
    local = struct.unpack_from("<4s5H3I2H", archive, cursor)
    assert local[0] == b"PK\x03\x04" and local[2] == item.flag_bits and local[3] == item.compress_type
    assert local[6] == local[7] == local[8] == 0
    name_len, extra_len = local[9:11]
    assert extra_len == 0
    name_at = cursor + 30
    assert archive[name_at:name_at + name_len].decode("ascii") == item.filename
    compressed_at = name_at + name_len
    compressed_end = compressed_at + item.compress_size
    descriptor = struct.unpack_from("<4s3I", archive, compressed_end)
    assert descriptor == (b"PK\x07\x08", item.CRC, item.compress_size, item.file_size)
    assert compressed_end + 16 <= cd_at
    # zipfile checks the CRC while reading the full member. A separately
    # bounded zlib read verifies exact deflate-stream termination and bytes.
    with archive_view.open(item, "r") as stream:
        payload = stream.read(item.file_size + 1)
        assert len(payload) == item.file_size and stream.read(1) == b""
    inflater = zlib.decompressobj(-15)
    independently_inflated = inflater.decompress(archive[compressed_at:compressed_end], item.file_size + 1)
    assert inflater.eof and inflater.unused_data == inflater.unconsumed_tail == b""
    assert independently_inflated == payload
    assert binascii.crc32(payload) & 0xffffffff == item.CRC
    observed = identity(payload)
    if item.filename == "ci-report.json":
        expected = identity(prior["readback/ci-report.json"])
    else:
        expected = ident_subset(inventory["files"][item.filename])
        assert inventory["files"][item.filename]["mode"] == 0o600
    assert observed == expected
    members[item.filename] = payload
    member_rows.append({"path": item.filename, **observed,
                        "crc32": format(item.CRC, "08x"),
                        "compressed_bytes": item.compress_size,
                        "local_header_offset": item.header_offset,
                        "compressed_offset": compressed_at,
                        "data_descriptor_offset": compressed_end,
                        "central_directory_and_local_headers_agree": True,
                        "zip_original_mode": "0600",
                        "whole_identity_equals_original_wrapper_inventory": True})
    cursor = compressed_end + 16
assert cursor == cd_at
archive_view.close()

assert len(readback["files"]) == 6
previous_six = []
for row in readback["files"]:
    retained_name = row["retained_file"]["relative_path"]
    retained = prior[retained_name]
    assert identity(retained) == ident_subset(row["retained_file"])
    if row["representation"] == "canonical-base64-text-with-final-newline":
        assert retained.endswith(b"\n") and retained.count(b"\n") == 1
        original_bytes = base64.b64decode(retained[:-1], validate=True)
        assert base64.b64encode(original_bytes) + b"\n" == retained
    else:
        assert row["representation"] == "exact-original-file-bytes"
        original_bytes = retained
    name = row["original_relative_path"]
    assert identity(original_bytes) == row["original_identity"]
    assert members[name] == original_bytes
    previous_six.append({"path": name, **identity(original_bytes), "whole_bytes_equal_prior_readback": True})
assert sum(row["bytes"] for row in previous_six) == 1532269
providers = restore["providers"]
assert len(providers) == 31
assert [row["index"] for row in providers] == list(range(26)) + list(range(27, 32))
assert [row["index"] for row in providers] == receipt["data"]["original_provider_indices"]
selected_receipt = {row["path"]: row for row in receipt["data"]["selected"]}
assert len(selected_receipt) == 33
ordered_providers = []
for row in providers:
    name = "recovery/" + row["relative_path"]
    observed = identity(members[name])
    assert observed == ident_subset(row) == ident_subset(selected_receipt[name])
    ordered_providers.append({"index": row["index"], "role": row["role"], "path": name,
                              **observed, "complete_payload_in_fixed_ZIP": True,
                              "ELF_parsed": False, "loaded_or_executed": False})
gates = []
for row in restore["gates"]:
    name = "recovery/" + row["relative_path"]
    assert identity(members[name]) == ident_subset(row) == ident_subset(selected_receipt[name])
    gates.append({"path": name, **identity(members[name]), "loaded_or_executed": False})
assert len(gates) == 2
assert sum(row["bytes"] for row in ordered_providers) == 1125264
assert sum(row["bytes"] for row in ordered_providers + gates) == 1437200
old_plan = next(row for row in ordered_providers if row["index"] == 29)
old_stack = next(row for row in ordered_providers if row["index"] == 31)
assert old_plan["bytes"] == 13656 and old_plan["sha256"] == "0d11cb3f017fac9907f0ea80262c8bd485a2bf50eaf9fc1dbefad68226e0d283"
assert old_stack["bytes"] == 8144 and old_stack["sha256"] == "54b66119a893daf23f74eed527a13e07f79bf5275d952f4fec8175de216ca104"
assert receipt["data"]["selected_files"] == 33 and receipt["data"]["selected_bytes"] == 1437200
assert restore["candidate_index26_restored"] is False
assert restore["restored_files"] == 33 and restore["restored_bytes"] == 1437200
assert len(members) == 39 and sum(len(raw) for raw in members.values()) == 2658820
assert not any("failure" in name for name in members)
assert read(ROOT / "original-artifact.zip") == archive
for row in config["prior_files"]:
    assert read(prior_root / row["name"]) == prior[row["name"]]
assert read(config["prior_READY"]["path"]) == prior_ready_raw
assert read(ROOT / "fresh-artifact-api.json") == fresh_api_raw
assert read(ROOT / "inputs.json") == config_raw
base64_raw = base64.b64encode(archive) + b"\n"
assert base64.b64decode(base64_raw[:-1], validate=True) == archive
base64_id = fresh("original-artifact.zip.base64", base64_raw)
source_id = identity(read(pathlib.Path(__file__)))
result = {
    "schema": "heptakernel.ordinary32-original-provider-ZIP-custody.v1",
    "status": "ORIGINAL_PROVIDER_ZIP_CUSTODY_VERIFIED",
    "original": original,
    "artifact": artifact,
    "ZIP": archive_id,
    "ZIP_retained_as": {"file": "original-artifact.zip.base64", **base64_id, "decoded_bytes_exactly_equal_saved_ZIP": True},
    "method": source_id,
    "inputs": {"configuration": identity(config_raw), "prior_READY": identity(prior_ready_raw),
               "fresh_artifact_API": identity(fresh_api_raw), "prior_files": prior_ids},
    "ZIP_structure": {"member_count": 39, "uncompressed_bytes": 2658820,
                      "central_directory_offset": cd_at, "central_directory_bytes": cd_bytes,
                      "physical_bytes_all_accounted_for": True,
                      "duplicate_or_unsafe_member_names": 0, "nonregular_members": 0,
                      "encrypted_members": 0, "archive_or_member_comments": 0,
                      "ZIP64": False, "whole_members_CRC32_checked": 39,
                      "whole_members_independent_deflate_stream_check": 39,
                      "all_members_equal_original_wrapper_inventory_or_ci_report": True},
    "members": member_rows,
    "six_prior_log_payloads": previous_six,
    "ordered_provider_payloads": ordered_providers,
    "gate_payloads": gates,
    "execution_start_record": parse(members["execution-start.json"]),
    "execution_terminal_record": parse(members["execution-terminal.json"]),
    "custody_delta": {"before": {"complete_provider_payloads_transferred": 0, "complete_gate_payloads": 2, "complete_log_files": 6},
                      "after": {"complete_provider_payloads_available_in_retained_ZIP": 31,
                                "complete_provider_bytes": 1125264,
                                "complete_selected_payloads": 33, "complete_selected_bytes": 1437200,
                                "all_original_artifact_files": 39,
                                "candidate_index26_present": False},
                      "old_plan_and_stack_identities_preserved": True},
    "execution": {"new_Python_standard_library_data_reader": 1, "original_restorer_or_project_methods_replayed": 0,
                  "original_large_XZ_archive_unpacked": 0, "ZIP_member_extractions_to_disk": 0,
                  "compiler_calls": 0, "linker_calls": 0, "gate_loads": 0, "native_calls": 0,
                  "guest_calls": 0, "workflow_reruns": 0, "ref_updates": 0},
    "qualification": {"saved_bytes_custody_only": True, "all31_provider_payloads_available_here": True,
                      "provider_ELF_or_typed_link_graph_qualified_by_this_delta": False,
                      "gate_ELF_or_loading_qualified": False, "ordinary32_bundle_admitted": False,
                      "native_qualified": False, "guest_qualified": False,
                      "default_changed": False, "full_Linux_rewrite_complete": False,
                      "stopped_native_paths_resumed": False},
    "temporary_download_URL_retained": False,
    "all_inputs_reread_unchanged": True
}
result_raw = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode("utf-8")
result_id = fresh("zip-custody-result.json", result_raw)
print(json.dumps({"status": result["status"], "result": result_id,
                  "ZIP": archive_id, "base64": base64_id,
                  "members": 39, "uncompressed_bytes": 2658820,
                  "whole_provider_payloads": 31, "whole_provider_bytes": 1125264,
                  "prior_six_whole_equal": True, "original_subjects_executed": 0}, sort_keys=True))
