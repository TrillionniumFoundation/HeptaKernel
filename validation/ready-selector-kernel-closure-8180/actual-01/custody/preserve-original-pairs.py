# SPDX-License-Identifier: GPL-2.0-only
"""Data-only preservation of fixed completed builds; no original code execution."""
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tarfile

ROOT = Path("/tmp/heptakernel-8180-ready-selector-closure-01")
WORK = Path("/tmp/heptakernel-8180-ready-compile-custody-k-01")
OUT = WORK / "publication"
NAMES = ("ready_exchange", "running_block", "idle_select", "dispatch_policy",
         "reserved_policy", "dispatch_compose", "dispatch_failstop",
         "terminal_dispatch", "frame_content", "restore_select",
         "stack_bounded_dispatch")
ROOT_FILES = ("observe-kernel-module-pair.py", "original-executions.json",
              "actual-output-identities.json", "preflight.py",
              "preflight-terminal.json", "root-source-review.json",
              "read-original-module-pairs.py", "original-readback-terminal.json")
MODULE_FILES = ("compiler", "input.hepta", "observer.py", "output-1",
                "output-2", "report.json", "spec.json", "stderr-1", "stderr-2")
PINNED = {
 "original-executions.json": (44129, "7442dda95d370389b24093fd1db9092ddede329f2e5e387c0cc51a6abe07e2ea", "be0a804779fd5e6b2602c3936cc0fe0abae2b788"),
 "actual-output-identities.json": (15760, "56cb90c547dfbc2f7fe6ac73f1cafd5981a75617fcca193fca6bbc26f804ba64", "2c6df044eeff121e9a2d17b6a998067d3d6f737c"),
}
MAX_FILE = 2 * 1024 * 1024
MAX_ORIGINAL = 32 * 1024 * 1024
PART_CHARS = 524288

def require(value, reason):
    if not value:
        raise ValueError(reason)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii")
                                     + b"\0" + raw).hexdigest()}

def identity_fields(obj):
    return {key: obj[key] for key in ("bytes", "sha256", "git_blob")}

def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def parse(raw):
    return json.loads(raw, object_pairs_hook=no_duplicates)

def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")

def stable_stat(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)

def read_relative(root_fd, name):
    parts = name.split("/")
    require(parts and all(p not in ("", ".", "..") for p in parts), "unsafe path")
    fd = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                              dir_fd=fd)
            os.close(fd)
            fd = next_fd
        file_fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
        try:
            before = os.fstat(file_fd)
            require(stat.S_ISREG(before.st_mode), "nonregular input")
            require(0 <= before.st_size <= MAX_FILE, "input extent")
            chunks, remaining = [], before.st_size
            while remaining:
                chunk = os.read(file_fd, min(65536, remaining))
                require(chunk, "short input")
                chunks.append(chunk)
                remaining -= len(chunk)
            require(os.read(file_fd, 1) == b"", "input grew")
            after = os.fstat(file_fd)
            require(stable_stat(before) == stable_stat(after), "input changed")
            require(stable_stat(os.stat(parts[-1], dir_fd=fd,
                                        follow_symlinks=False)) == stable_stat(after),
                    "input path changed")
            return b"".join(chunks), after
        finally:
            os.close(file_fd)
    finally:
        os.close(fd)

def write_new(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(raw)
        while view:
            written = os.write(fd, view)
            require(written > 0, "short write")
            view = view[written:]
        os.fsync(fd)
        require(stat.S_IMODE(os.fstat(fd).st_mode) == 0o600, "output mode")
    finally:
        os.close(fd)
    require(path.read_bytes() == raw, "saved output differs")

def expected_paths():
    result = list(ROOT_FILES)
    for name in NAMES:
        result.append("specs/" + name + ".json")
        result.extend("module-pairs-01/" + name + "/" + leaf for leaf in MODULE_FILES)
        result.extend("module-pairs-01-" + name + "." + ext
                      for ext in ("stdout", "stderr"))
    require(len(result) == len(set(result)) == 140, "fixed roster")
    return sorted(result)

def inventory_paths(root_fd):
    observed, observed_dirs = [], set()
    expected_dirs = {"specs", "module-pairs-01"}
    expected_dirs.update("module-pairs-01/" + name for name in NAMES)
    def walk(fd, prefix):
        for name in sorted(os.listdir(fd)):
            require("/" not in name and name not in (".", ".."), "directory entry")
            rel = prefix + name
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISDIR(st.st_mode):
                require(rel in expected_dirs, "unexpected directory")
                observed_dirs.add(rel)
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                dir_fd=fd)
                try:
                    walk(child, rel + "/")
                finally:
                    os.close(child)
            else:
                require(stat.S_ISREG(st.st_mode), "symlink or special input")
                observed.append(rel)
    walk(root_fd, "")
    require(observed_dirs == expected_dirs, "missing directory")
    require(sorted(observed) == expected_paths(), "original roster changed")
    return sorted(observed)

def verify_existing_records(data):
    for path, pin in PINNED.items():
        require(tuple(identity(data[path]).values()) == pin, "fixed top record")
    executions = parse(data["original-executions.json"])
    actual = parse(data["actual-output-identities.json"])
    require(executions["schema"] ==
            "heptakernel.eleven-kernel-module-pairs-original-executions.v1",
            "execution schema")
    require(actual["schema"] ==
            "heptakernel.eleven-module-actual-output-identities.v1", "actual schema")
    require(actual["status"] == "ALL_ORIGINAL_PAIRS_EXIT_ZERO_FULL_OUTPUTS_EQUAL",
            "actual status")
    require([m["name"] for m in executions["modules"]] == list(NAMES),
            "execution module order")
    require([m["name"] for m in actual["modules"]] == list(NAMES),
            "actual module order")
    require(executions["expected_compiler_calls"] == actual["compiler_calls"] == 22,
            "original compiler count")
    require(actual["module_count"] == 11, "module count")
    require(executions["original_cases_replayed"] is False, "old replay flag")
    require(executions["target_object_executions"] == actual["target_executions"] == 0,
            "original target counts")
    for record in (executions, actual):
        require(record["native_units"] == record["guest_boots"] == 0,
                "original scope counts")
    observer = identity(data["observe-kernel-module-pair.py"])
    require(observer == executions["observer"], "observer binding")
    preflight_terminal = parse(data["preflight-terminal.json"])
    require(preflight_terminal == executions["preflight_terminal"], "preflight binding")
    require(preflight_terminal["exit_code"] == 0, "preflight terminal")
    preflight = parse(preflight_terminal["output"])
    require(preflight["status"] == "ALL_ELEVEN_FIXED_SPECS_WHOLE_INPUTS_AND_FRESH_OUTPUTS_PASS",
            "preflight status")
    require(preflight["module_count"] == len(preflight["modules"]) == 11,
            "preflight module count")
    terminal = parse(data["original-readback-terminal.json"])
    require(terminal["exit_code"] == 0 and terminal["chunk_id"] ==
            actual["whole_original_readback_terminal"] == "c011c9",
            "original data readback terminal")
    readback = parse(terminal["output"])
    require(readback["status"] == "ALL_ELEVEN_ORIGINAL_BUILD_PAIRS_COMPLETE_READBACK_PASS",
            "original data readback status")
    require(readback["module_count"] == len(readback["modules"]) == 11,
            "readback count")
    require(readback["compiler_calls_by_reader"] == readback["kernel_object_executions"] == 0,
            "readback scope")
    require([m["name"] for m in readback["modules"]] == list(NAMES), "readback order")
    summaries = []
    for index, name in enumerate(NAMES):
        execution = executions["modules"][index]
        actual_module = actual["modules"][index]
        old_readback = readback["modules"][index]
        stem = "module-pairs-01/" + name + "/"
        leaf = {key: data[stem + key] for key in MODULE_FILES}
        spec_raw = data["specs/" + name + ".json"]
        require(spec_raw == leaf["spec.json"], "spec copy")
        spec, report = parse(spec_raw), parse(leaf["report.json"])
        launch = execution["launch"]
        outer = execution["terminal"]
        require(outer["exit_code"] == 0 and outer.get("output", "") == "", "outer terminal")
        require(outer == actual_module["original_terminal"], "terminal binding")
        require(execution["module_path"] == actual_module["module_path"] ==
                old_readback["module_path"], "module path")
        require(identity(spec_raw) == launch["whole_spec"], "launch spec bytes")
        require(spec == launch["spec"] == report["spec"], "spec semantics")
        require(identity(spec_raw) == report["spec_identity"], "report spec bytes")
        require(spec["kind"] == report["kind"] == "kernel_object", "build kind")
        require(spec["schema"] == "heptakernel.ready-selector-kernel-module-pair.v1",
                "spec schema")
        require(identity(leaf["input.hepta"]) == identity_fields(spec["source"]) ==
                identity_fields(actual_module["source"]), "whole source")
        require(identity(leaf["compiler"]) == identity_fields(spec["compiler"]),
                "whole compiler copy")
        require(leaf["observer.py"] == data["observe-kernel-module-pair.py"] and
                report["observer"] == launch["observer"] == observer, "observer copies")
        pre = preflight["modules"][index]
        require(pre["output_fresh"] is True and pre["spec"] == identity(spec_raw) and
                pre["source"] == spec["source"] and
                pre["exports"] == spec["expected_exports"], "preflight module")
        require(leaf["output-1"] == leaf["output-2"], "pair bytes")
        output_id = identity(leaf["output-1"])
        require(output_id == report["output"] == actual_module["output"], "output identity")
        require(identity(leaf["report.json"]) == actual_module["report"],
                "report identity")
        require(report["schema"] ==
                "heptakernel.ready-selector-kernel-module-pair-result.v1", "report schema")
        require(report["status"] == "PASS_COMPILATION_PAIR_AND_ELF_DATA_REVIEW",
                "original report status")
        require(report["actual_compiler_calls"] == report["planned_compiler_calls"]
                == actual_module["compiler_calls"] == 2, "pair calls")
        require(report["identical_outputs"] is True and
                report["complete_inputs_outputs_postchecked"] is True and
                report["successful_original_outer_terminal_required"] is True and
                report["first_failure"] is None, "original report completion")
        for key in ("guest_boots", "native_units", "kernel_object_executions",
                    "old_workflows_invoked"):
            require(report[key] == 0, "report scope")
        require(actual_module["target_executions"] == 0, "module target scope")
        require(leaf["stderr-1"] == leaf["stderr-2"] == b"", "compiler stderr")
        require(len(report["commands"]) == 2, "command count")
        cwd = str(ROOT / "module-pairs-01" / name)
        for ordinal, command in enumerate(report["commands"], 1):
            require(command["ordinal"] == ordinal and command["attempted"] is True and
                    command["returncode"] == 0, "original compiler terminal")
            require(command["argv"] == [cwd + "/compiler"] and
                    command["cwd"] == cwd and command["environment"] == {"PATH": ""},
                    "recorded original compiler argv")
            require(command["stdin"] == identity(leaf["input.hepta"]) and
                    command["stdout"] == identity(leaf["output-" + str(ordinal)]) and
                    command["stderr"] == identity(leaf["stderr-" + str(ordinal)]),
                    "whole command streams")
        require(report["ELF"]["text"] == actual_module["text"] and
                report["ELF"]["exports"] == actual_module["exports"], "ELF report binding")
        text_record = [s for s in report["ELF"]["sections"] if s["name"] == ".text"]
        require(len(text_record) == 1, "text record")
        section = text_record[0]
        start, extent = section["offset"], section["bytes"]
        require(type(start) is int and type(extent) is int and
                0 <= start <= start + extent <= len(leaf["output-1"]), "text bounds")
        require(identity(leaf["output-1"][start:start + extent]) ==
                section["identity"] == actual_module["text"], "whole reported text")
        stdout = data["module-pairs-01-" + name + ".stdout"]
        stderr = data["module-pairs-01-" + name + ".stderr"]
        require(stderr == b"", "observer stderr")
        require(parse(stdout) == {
            "compiler_calls": 2, "kernel_object_executions": 0, "kind": "kernel_object",
            "output": output_id, "status": report["status"]}, "observer stdout")
        require(old_readback["complete_originals_postread"] is True and
                old_readback["whole_outputs_equal"] is True and
                old_readback["new_compiler_calls_by_reader"] ==
                old_readback["target_executions"] == 0, "previous reader scope")
        for role, raw in (("report", leaf["report.json"]), ("stdout", stdout),
                          ("stderr", stderr)):
            require(old_readback[role + "_identity"] == identity(raw) and
                    old_readback[role + "_text"].encode("utf-8") == raw,
                    "previous reader complete text")
        expected_whole_files = {
            str(ROOT / stem / item): identity(leaf[item]) for item in MODULE_FILES
        }
        observed_whole_files = old_readback["whole_files"]
        require(len(observed_whole_files) == len(expected_whole_files), "previous file count")
        require({row["path"]: identity_fields(row) for row in observed_whole_files} ==
                expected_whole_files, "previous complete file identities")
        summaries.append({
            "name": name, "module_path": execution["module_path"],
            "source": identity(leaf["input.hepta"]), "output": output_id,
            "report": identity(leaf["report.json"]), "text": actual_module["text"],
            "original_outer_terminal": outer, "original_child_returncodes": [0, 0],
            "original_compiler_calls": 2, "whole_pair_equal": True,
            "complete_streams_and_previous_readback_bound": True,
        })
    require(sum(m["source"]["bytes"] for m in summaries) == actual["source_bytes"]
            == 557492, "source total")
    require(sum(m["output"]["bytes"] for m in summaries) ==
            actual["one_set_object_bytes"] == 482744, "object total")
    require(sum(m["text"]["bytes"] for m in summaries) ==
            actual["one_set_text_bytes"] == 475550, "text total")
    return summaries

def main():
    os.umask(0o077)
    require(len(sys.argv) == 1, "fixed invocation only")
    source_raw = Path(__file__).read_bytes()
    OUT.mkdir(mode=0o700)
    root_fd = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        root_stat = os.fstat(root_fd)
        paths = inventory_paths(root_fd)
        data, snapshots, members = {}, {}, []
        total = 0
        for path in paths:
            raw, st = read_relative(root_fd, path)
            total += len(raw)
            require(total <= MAX_ORIGINAL, "aggregate extent")
            data[path], snapshots[path] = raw, stable_stat(st)
            members.append({"path": path, **identity(raw),
                            "original_mode": oct(stat.S_IMODE(st.st_mode)),
                            "original_stat": {
                                "device": st.st_dev, "inode": st.st_ino,
                                "links": st.st_nlink, "mtime_ns": st.st_mtime_ns,
                                "ctime_ns": st.st_ctime_ns}})
        summaries = verify_existing_records(data)
        tar_stream = io.BytesIO()
        with tarfile.open(fileobj=tar_stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for path in paths:
                info = tarfile.TarInfo(path)
                info.size = len(data[path])
                info.mode, info.uid, info.gid, info.mtime = 0o600, 0, 0, 0
                info.uname, info.gname = "", ""
                archive.addfile(info, io.BytesIO(data[path]))
        tar_raw = tar_stream.getvalue()
        gzip_stream = io.BytesIO()
        with gzip.GzipFile(fileobj=gzip_stream, mode="wb", filename="",
                           compresslevel=9, mtime=0) as compressed:
            compressed.write(tar_raw)
        archive_raw = gzip_stream.getvalue()
        write_new(WORK / "originals.tar.gz", archive_raw)
        base64_raw = base64.b64encode(archive_raw)
        parts = []
        for ordinal, offset in enumerate(range(0, len(base64_raw), PART_CHARS), 1):
            name = "originals.tar.gz.base64.part-%04d" % ordinal
            encoded = base64_raw[offset:offset + PART_CHARS] + b"\n"
            require(len(encoded) <= PART_CHARS + 1, "part extent")
            write_new(OUT / name, encoded)
            parts.append({"ordinal": ordinal, "path": name,
                          "base64_characters": len(encoded) - 1, **identity(encoded)})
        rebuilt = b"".join((OUT / item["path"]).read_bytes()[:-1] for item in parts)
        require(rebuilt == base64_raw, "complete encoded reconstruction")
        decoded = base64.b64decode(rebuilt, validate=True)
        require(decoded == archive_raw, "complete archive reconstruction")
        unpacked = gzip.decompress(decoded)
        require(unpacked == tar_raw, "complete decompression readback")
        with tarfile.open(fileobj=io.BytesIO(unpacked), mode="r:") as archive:
            infos = archive.getmembers()
            require([i.name for i in infos] == paths, "archive exact member order")
            for info in infos:
                require(info.isfile() and info.mode == 0o600 and
                        info.uid == info.gid == info.mtime == 0 and
                        info.uname == info.gname == "", "archive member metadata")
                require(archive.extractfile(info).read() == data[info.name],
                        "archive complete member readback")
        require(inventory_paths(root_fd) == paths, "postread roster")
        for path in paths:
            current, st = read_relative(root_fd, path)
            require(current == data[path] and stable_stat(st) == snapshots[path],
                    "original changed before completion")
        require(os.fstat(root_fd).st_ino == root_stat.st_ino and
                os.stat(ROOT, follow_symlinks=False).st_ino == root_stat.st_ino and
                os.stat(ROOT, follow_symlinks=False).st_dev == root_stat.st_dev,
                "original root replaced")
        require(Path(__file__).read_bytes() == source_raw, "preserver source changed")
        inventory = {
            "schema": "heptakernel.ready-selector-closure-original-inventory.v1",
            "original_root": str(ROOT), "file_count": len(paths),
            "original_file_bytes": total, "members": members,
            "complete_original_bytes_read_and_postread": True,
            "original_metadata_retained_here": True,
            "archive_member_modes": "0600; original execution permissions not applied",
        }
        inventory_raw = json_bytes(inventory)
        write_new(OUT / "original-members.json", inventory_raw)
        archive_manifest = {
            "schema": "heptakernel.ready-selector-closure-original-archive.v1",
            "member_count": len(paths), "member_bytes": total,
            "tar": identity(tar_raw), "gzip": identity(archive_raw),
            "base64_without_part_linefeeds": identity(base64_raw),
            "encoding": "RFC4648 standard base64; concatenate parts after removing exactly one final LF",
            "maximum_base64_characters_per_part": PART_CHARS,
            "parts": parts, "member_inventory": identity(inventory_raw),
            "gzip_options": {"level": 9, "mtime": 0, "filename": ""},
            "tar_options": {"format": "USTAR", "order": "lexicographic paths",
                            "mode": "0600", "uid": 0, "gid": 0, "mtime": 0},
            "whole_saved_parts_and_archive_and_members_read_back": True,
            "no_member_extracted_or_executed": True,
        }
        manifest_raw = json_bytes(archive_manifest)
        write_new(OUT / "archive-manifest.json", manifest_raw)
        write_new(OUT / "preserve-original-pairs.py", source_raw)
        result = {
            "schema": "heptakernel.ready-selector-closure-original-custody-review.v1",
            "status": "COMPLETE_FIXED_ORIGINALS_AND_ARCHIVE_READBACK_PASS",
            "requires_successful_preserver_terminal": True,
            "failure_marker": "preservation-failure.json",
            "preserver": identity(source_raw),
            "fixed_original_records": {p: identity(data[p]) for p in PINNED},
            "original_file_count": len(paths), "original_file_bytes": total,
            "member_inventory": identity(inventory_raw),
            "archive_manifest": identity(manifest_raw),
            "original_pairs": summaries,
            "original_outer_exit_zero_count": 11,
            "original_child_compiler_exit_zero_count": 22,
            "whole_originals_stable_before_and_after_archive": True,
            "all_140_archived_members_equal_original_bytes": True,
            "all_saved_base64_parts_fully_reassembled": True,
            "original_reports_and_terminals_and_streams_bound": True,
            "new_compiler_calls_by_preserver": 0,
            "saved_methods_executed_by_preserver": 0,
            "objects_loaded_or_executed_by_preserver": 0,
            "native_units_by_preserver": 0, "guest_boots_by_preserver": 0,
            "qualification": {
                "custody_and_record_consistency_only": True,
                "ELF_report_text_extent_bytes_bound": True,
                "new_independent_ELF_structure_review": False,
                "source_to_machine_semantic_proof": False,
                "scheduler_runtime_qualified": False,
                "stack_budget_qualified": False,
                "previous_runtime_qualification_inherited": False,
            },
        }
        result_raw = json_bytes(result)
        write_new(OUT / "custody-review.json", result_raw)
        print(json.dumps({
            "status": result["status"], "original_files": len(paths),
            "original_bytes": total, "gzip": identity(archive_raw),
            "parts": len(parts), "result": identity(result_raw),
            "original_outer_exit_zero_count": 11,
            "original_child_compiler_exit_zero_count": 22,
            "new_compiler_calls": 0, "target_executions": 0,
        }, sort_keys=True), flush=True)
    finally:
        os.close(root_fd)

if __name__ == "__main__":
    try:
        main()
    except BaseException as failure:
        marker = {
            "schema": "heptakernel.ready-selector-closure-custody-failure.v1",
            "status": "PRESERVATION_FAILED",
            "type": type(failure).__name__,
            "message": str(failure),
            "no_success_handoff": True,
        }
        if OUT.is_dir():
            try:
                write_new(OUT / "preservation-failure.json", json_bytes(marker))
            except BaseException as marker_failure:
                print("failure-marker-write-error: " + repr(marker_failure), file=sys.stderr)
        print(json.dumps(marker, sort_keys=True), file=sys.stderr, flush=True)
        raise
