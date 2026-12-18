#!/usr/bin/env python3
"""Actual local-file regressions for archive_engine; no project code is run."""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import io
import json
import lzma
import os
from pathlib import Path
import resource
import stat
import sys
import tarfile
import time
import traceback
import uuid

if sys.flags.optimize:
    raise SystemExit("Regression assertions must be enabled")

ENGINE = Path(__file__).with_name("archive_engine.py")
spec = importlib.util.spec_from_file_location("file_archive_engine_under_test", ENGINE)
engine = importlib.util.module_from_spec(spec)
spec.loader.exec_module(engine)


def sha_file(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        while data := stream.read(1024 * 1024):
            h.update(data)
    return h.hexdigest()


def identity(path):
    data = Path(path).read_bytes()
    return {
        "path": str(path), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
        "git_blob_sha1": hashlib.sha1(
            ("blob " + str(len(data)) + "\0").encode("ascii") + data).hexdigest(),
    }


def independent_snapshot(root):
    rows = []
    paths = [Path(root)]
    while paths:
        path = paths.pop()
        info = path.lstat()
        row = {
            "path": str(path), "mode": info.st_mode, "uid": info.st_uid,
            "gid": info.st_gid, "size": info.st_size, "mtime_ns": info.st_mtime_ns,
            "ctime_ns": info.st_ctime_ns, "device": info.st_dev,
            "inode": info.st_ino, "nlink": info.st_nlink,
        }
        if stat.S_ISLNK(info.st_mode):
            row["target"] = os.readlink(path)
        elif stat.S_ISDIR(info.st_mode):
            paths.extend(sorted(path.iterdir(), reverse=True))
        elif stat.S_ISREG(info.st_mode):
            row["sha256"] = sha_file(path)
        else:
            raise AssertionError("Unexpected fixture special file")
        rows.append(row)
    return sorted(rows, key=lambda row: row["path"])


def expect_archive_rejection(path, index_bytes, expected_message=None):
    try:
        engine.verify_archive(path, index_bytes)
    except engine.ArchiveError as error:
        if expected_message:
            assert expected_message in str(error), str(error)
        return {"status": "REJECTED_AS_EXPECTED", "error_type": type(error).__name__,
                "error": str(error), "artifact": str(path)}
    raise AssertionError("Changed/truncated archive was accepted: " + str(path))


def expect_failed_run(config, task):
    try:
        engine.run(config, task)
    except engine.ArchiveFailure as error:
        assert error.report["status"] == "FAILED"
        assert error.report_path and Path(error.report_path).is_file()
        saved = json.loads(Path(error.report_path).read_bytes())
        assert saved["status"] == "FAILED"
        return error
    raise AssertionError("Invalid or changed originals were accepted")


def main():
    base = ENGINE.parent / ("engine-regression-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
                            + "-" + uuid.uuid4().hex[:8])
    base.mkdir(mode=0o700)
    report = {"schema": "pure-file-archive-regression.v1", "status": "FAILED",
              "root": str(base), "engine": identity(ENGINE), "cases": []}
    started = time.monotonic()
    try:
        source = base / "originals"
        nested = source / "nested"
        nested.mkdir(parents=True)
        (source / "empty-directory").mkdir()
        # Incompressible deterministic content crosses the fixed 8 MiB part
        # boundary.  Two independent source files deliberately have different modes.
        payload = hashlib.shake_256(b"archive regression original bytes v1").digest(
            8 * 1024 * 1024 + 12345)
        a, b = source / "a.bin", nested / "duplicate different mode.bin"
        a.write_bytes(payload)
        b.write_bytes(payload)
        a.chmod(0o640)
        b.chmod(0o751)
        (nested / "empty").write_bytes(b"")
        (nested / "small.json").write_bytes(b'{"raw":true}\n')
        (nested / "relative-link").symlink_to("../a.bin")
        (nested / "dangling-link").symlink_to("does-not-exist")
        (nested / "directory-loop").symlink_to(".")
        (source / "empty-directory").chmod(0o711)
        current = base / "current"
        current.symlink_to("originals/a.bin")
        task = base / "task"
        supplemental = task / "supplemental"
        supplemental.mkdir(parents=True)
        receipt = supplemental / "original-receipt.json"
        receipt.write_bytes(b'{ "original": 1, "keep_spaces": true }\n')
        config = {
            "selections": [
                {"name": "proof/source", "path": str(source), "recursive": True},
                {"name": "public/current", "path": str(current), "recursive": False},
                {"name": "controller/original.json", "path": str(receipt), "recursive": False},
            ],
            "expected_files": {
                str(a): {"bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()},
                str(receipt): {"bytes": receipt.stat().st_size, "sha256": sha_file(receipt)},
            },
        }
        before = independent_snapshot(source)
        result = engine.run(config, task)
        assert result["status"] == "PASS"
        assert result["lzma_dict_size_bytes"] == 64 * 1024 * 1024
        assert independent_snapshot(source) == before
        assert receipt.read_bytes() == b'{ "original": 1, "keep_spaces": true }\n'
        assert os.readlink(current) == "originals/a.bin"
        index_path = Path(result["index_path"])
        index_bytes = index_path.read_bytes()
        index = json.loads(index_bytes)
        rows = {row["name"]: row for row in index["entries"]}
        first = rows["proof/source/a.bin"]
        second = rows["proof/source/nested/duplicate different mode.bin"]
        assert first["object_member"] == second["object_member"]
        assert first["mode"] == 0o640 and second["mode"] == 0o751
        assert first["inode"] != second["inode"] and first["nlink"] == second["nlink"] == 1
        assert rows["proof/source/nested/empty"]["size"] == 0
        assert rows["proof/source/empty-directory"]["kind"] == "directory"
        assert rows["proof/source/nested/relative-link"]["target"] == "../a.bin"
        assert rows["proof/source/nested/dangling-link"]["target"] == "does-not-exist"
        assert rows["proof/source/nested/directory-loop"]["target"] == "."
        assert rows["public/current"]["kind"] == "symlink"
        assert len(rows) == len(before) + 2
        archive_path = Path(result["archive_path"])
        saved_archive_sha = sha_file(archive_path)
        saved_report_bytes = Path(result["report_path"]).read_bytes()
        # Independent stdlib reopen checks all members, not engine's reader.
        with tarfile.open(archive_path, "r:xz") as archive:
            members = archive.getmembers()
            assert all(member.type == tarfile.REGTYPE and not member.linkname
                       for member in members)
            assert archive.extractfile("index.json").read() == index_bytes
            assert len(members) == 1 + index["stored_object_count"]
            for obj in index["objects"]:
                data = archive.extractfile(obj["member"]).read()
                assert len(data) == obj["bytes"]
                assert hashlib.sha256(data).hexdigest() == obj["sha256"]
                assert hashlib.sha1(
                    ("blob " + str(len(data)) + "\0").encode("ascii") + data
                ).hexdigest() == obj["git_blob_sha1"]
        volumes = json.loads(Path(result["volumes_index_path"]).read_bytes())
        assert volumes["part_count"] == 2
        assert volumes["parts"][0]["bytes"] == 8 * 1024 * 1024
        assert 0 < volumes["parts"][1]["bytes"] < 8 * 1024 * 1024
        joined = hashlib.sha256()
        joined_bytes = 0
        for part in volumes["parts"]:
            assert part["offset"] == joined_bytes
            data = Path(part["path"]).read_bytes()
            assert len(data) == part["bytes"]
            assert hashlib.sha256(data).hexdigest() == part["sha256"]
            assert hashlib.sha1(
                ("blob " + str(len(data)) + "\0").encode("ascii") + data
            ).hexdigest() == part["git_blob_sha1"]
            joined.update(data)
            joined_bytes += len(data)
        assert joined.hexdigest() == saved_archive_sha
        assert joined_bytes == archive_path.stat().st_size
        report["cases"].append({
            "name": "complete-independent-file-roundtrip", "status": "PASS",
            "archive_report": result["report_path"], "counts": result["counts"],
            "archive_bytes": archive_path.stat().st_size, "volume_count": 2,
            "default_64MiB_dictionary_exercised": True,
            "different_modes_and_distinct_source_inodes_preserved_in_index": True,
            "empty_file_empty_directory_and_three_symlink_forms_retained": True,
            "supplemental_input_within_task_supported": True,
            "originals_independently_snapshotted_unchanged": True,
        })
        bad = base / "negative-archives"
        bad.mkdir()
        # Corrupt valid tar content while keeping a valid XZ stream and footer.
        altered = bad / "changed-object-valid-xz.tar.xz"
        changed = False
        with tarfile.open(archive_path, "r:xz") as original, altered.open("xb") as raw:
            with lzma.LZMAFile(raw, "w", format=lzma.FORMAT_XZ,
                               filters=[{"id": lzma.FILTER_LZMA2, "preset": 1,
                                         "dict_size": 1024 * 1024}]) as compressed:
                with tarfile.open(fileobj=compressed, mode="w|",
                                  format=tarfile.USTAR_FORMAT) as replacement:
                    for member in original:
                        data = original.extractfile(member).read()
                        if member.name.startswith("objects/") and data and not changed:
                            data = bytes([data[0] ^ 1]) + data[1:]
                            changed = True
                        replacement.addfile(copy.copy(member), io.BytesIO(data))
        assert changed
        report["cases"].append({
            "name": "valid-xz-object-byte-tampering",
            **expect_archive_rejection(altered, index_bytes, "differs byte-for-byte"),
        })
        raw_archive = archive_path.read_bytes()
        corrupted = bad / "compressed-byte-corruption.tar.xz"
        changed_raw = bytearray(raw_archive)
        changed_raw[len(changed_raw) // 2] ^= 1
        corrupted.write_bytes(changed_raw)
        report["cases"].append({
            "name": "compressed-byte-tampering",
            **expect_archive_rejection(corrupted, index_bytes),
        })
        truncated = bad / "missing-xz-footer.tar.xz"
        truncated.write_bytes(raw_archive[:-12])
        report["cases"].append({
            "name": "truncated-footer-after-tar-members",
            **expect_archive_rejection(truncated, index_bytes, "Truncated XZ"),
        })
        wrong = copy.deepcopy(config)
        wrong["expected_files"][str(a)]["sha256"] = "0" * 64
        failure = expect_failed_run(wrong, task)
        assert Path(failure.report["output_directory"]) != Path(result["output_directory"])
        assert sha_file(archive_path) == saved_archive_sha
        assert Path(result["report_path"]).read_bytes() == saved_report_bytes
        report["cases"].append({
            "name": "expected-anchor-rejection-and-no-overwrite",
            "status": "REJECTED_AS_EXPECTED", "failure_report": failure.report_path,
            "previous_complete_outputs_unchanged": True,
        })
        overlap = copy.deepcopy(config)
        overlap["selections"].append(
            {"name": "proof/source/overlap", "path": str(a), "recursive": False})
        failure = expect_failed_run(overlap, base / "overlap-task")
        assert "Overlapping" in failure.report["error"]
        report["cases"].append({
            "name": "overlapping-archive-name-rejection",
            "status": "REJECTED_AS_EXPECTED", "failure_report": failure.report_path,
        })
        special_source = base / "special-originals"
        special_source.mkdir()
        os.mkfifo(special_source / "fifo", 0o600)
        failure = expect_failed_run({
            "selections": [{"name": "special", "path": str(special_source), "recursive": True}],
        }, base / "special-task")
        assert "Special file refused" in failure.report["error"]
        report["cases"].append({
            "name": "special-file-rejection-without-opening-fifo",
            "status": "REJECTED_AS_EXPECTED", "failure_report": failure.report_path,
        })
        mutation_source = base / "changed-originals"
        mutation_source.mkdir()
        changing = mutation_source / "original"
        changing.write_bytes(b"the original bytes before the final pass\n")
        saved_verifier = engine.verify_archive

        def verify_then_change_fixture(*args, **kwargs):
            checked = saved_verifier(*args, **kwargs)
            data = changing.read_bytes()
            changing.write_bytes(bytes([data[0] ^ 1]) + data[1:])
            return checked

        engine.verify_archive = verify_then_change_fixture
        try:
            failure = expect_failed_run({
                "selections": [{"name": "changing", "path": str(mutation_source), "recursive": True}],
                "lzma_dict_size_bytes": 1024 * 1024,
            }, base / "mutation-task")
        finally:
            engine.verify_archive = saved_verifier
        assert failure.report["phase"] == "final-original-enumeration-and-full-hashes"
        assert Path(failure.report["archive_path"]).is_file()
        assert failure.report["archive_roundtrip"]["status"] == "PASS"
        report["cases"].append({
            "name": "original-change-after-archive-readback-rejected",
            "status": "REJECTED_AS_EXPECTED", "failure_report": failure.report_path,
            "complete_archive_and_completed_roundtrip_retained": True,
        })
        assert independent_snapshot(source) == before
        assert Path(result["report_path"]).read_bytes() == saved_report_bytes
        report.update(status="PASS", positive_archive_report=result["report_path"],
                      case_count=len(report["cases"]))
    except BaseException as error:
        report.update(error_type=type(error).__name__, error=str(error),
                      traceback=traceback.format_exc())
        raise
    finally:
        report.update(duration_seconds=time.monotonic() - started,
                      peak_process_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        path = base / "regression-report.json"
        with path.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2, sort_keys=True)
            stream.write("\n")
        print(json.dumps({"status": report["status"], "report": str(path),
                          "duration_seconds": report["duration_seconds"],
                          "peak_process_rss_kib": report["peak_process_rss_kib"]},
                         sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
