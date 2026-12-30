#!/usr/bin/env python3
"""Tiny file fixtures for joint capsule admission and fresh restoration."""
from __future__ import annotations

import copy
import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("union_reader", HERE / "capsule_union_readback.py")
union = importlib.util.module_from_spec(spec)
spec.loader.exec_module(union)
retained = union.helpers(HERE / "capsule_readback_v1.py")


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def fixture(directory, *, base=False, duplicate=False, root_mode=0o755, unsafe=False):
    directory.mkdir()
    members = {
        "payload": {"kind": "directory", "mode": root_mode},
        "payload/shared": {"kind": "directory", "mode": 0o750},
    }
    content = {"payload/shared/base.bin": b"base bytes\x00\xff"} if base else {
        "payload/shared/new.bin": b"new evidence\x00",
        "payload/new/runner": b"#!/bin/sh\nexit 0\n",
    }
    if not base:
        members["payload/new"] = {"kind": "directory", "mode": 0o751}
    if duplicate:
        content["payload/shared/base.bin"] = b"base bytes\x00\xff"
    if unsafe:
        content["payload/../escape"] = b"not admitted"
    for name, raw in content.items():
        members[name] = {"kind": "file", "mode": 0o755 if name.endswith("/runner") else 0o640,
                         **identity(raw)}
    members = dict(sorted(members.items()))
    manifest = {
        "schema": "heptakernel.runtime103-evidence-members.v1" if base else union.SCHEMA + ".members",
        "source_commit": union.SOURCE_COMMIT, "original_absolute_root": "/captured",
        "members": members,
        "files": len(content), "directories": len(members) - len(content),
        "payload_bytes": sum(len(b) for b in content.values()),
    }
    raw_manifest = encoded(manifest)
    compressed_manifest = gzip.compress(raw_manifest, mtime=0)
    (directory / "members.json.gz").write_bytes(compressed_manifest)
    tar = io.BytesIO()
    with tarfile.open(fileobj=tar, mode="w", format=tarfile.PAX_FORMAT) as out:
        for name, row in members.items():
            entry = tarfile.TarInfo(name)
            entry.mode, entry.mtime, entry.uid, entry.gid = row["mode"], 0, 0, 0
            if row["kind"] == "directory":
                entry.type, entry.size = tarfile.DIRTYPE, 0
                out.addfile(entry)
            else:
                entry.type, entry.size = tarfile.REGTYPE, row["bytes"]
                out.addfile(entry, io.BytesIO(content[name]))
    raw_tar = tar.getvalue()
    compressed = gzip.compress(raw_tar, mtime=0)
    parts = []
    for offset in range(0, len(compressed), 113):
        name = "payload.tar.gz.part-" + str(len(parts)).zfill(3)
        raw = compressed[offset:offset + 113]
        (directory / name).write_bytes(raw)
        parts.append({"name": name, **identity(raw)})
    index = {
        "schema": "heptakernel.runtime103-evidence-capsule.v1" if base else union.SCHEMA,
        "status": "BYTE_MODE_READBACK_PASS",
        "source_commit": union.SOURCE_COMMIT, "original_absolute_root": "/captured",
        "payload_files": manifest["files"], "payload_directories": manifest["directories"],
        "payload_bytes": manifest["payload_bytes"], "tar": identity(raw_tar), "gzip": identity(compressed),
        "parts": parts, "maximum_part_bytes": union.PART_LIMIT,
        "member_manifest": {"name": "members.json.gz", **identity(compressed_manifest),
                            "raw_bytes": len(raw_manifest), "raw_sha256": hashlib.sha256(raw_manifest).hexdigest()},
    }
    if not base:
        index["base_dependency"] = copy.deepcopy(union.BASE_PIN)
    (directory / "capsule.json").write_bytes(encoded(index))
    return index, manifest


def refused(action, label):
    try:
        action()
    except (ValueError, FileExistsError):
        return label
    raise AssertionError("negative control unexpectedly admitted: " + label)


def main():
    negative = []
    with tempfile.TemporaryDirectory(prefix="runtime104-union-fixture-") as raw:
        root = Path(raw)
        base_dir, delta_dir = root / "base", root / "delta"
        base_index, base_manifest = fixture(base_dir, base=True)
        original_pin = union.BASE_PIN
        # Test-only dependency. There is no production CLI switch for another base.
        union.BASE_PIN = {
            **original_pin,
            "capsule_index": identity((base_dir / "capsule.json").read_bytes()),
            "gzip": base_index["gzip"], "tar": base_index["tar"],
            "member_manifest": union.scalar_identity(base_index["member_manifest"]),
        }
        try:
            fixture(delta_dir)
            loaded, members, receipt = union.admission(base_dir, delta_dir, retained)
            assert receipt["inherited_files_duplicated_or_replaced"] == 0
            assert receipt["union_files"] == 3 and receipt["union_directories"] == 3
            assert receipt["new_guest_executions"] == receipt["new_native_calls"] == 0
            destination = root / "fresh"
            union.restore_fresh(loaded, members, destination, retained)
            assert union.restored_snapshot(destination, retained) == members
            assert (destination / "shared/base.bin").read_bytes() == b"base bytes\x00\xff"
            assert stat.S_IMODE((destination / "new").stat().st_mode) == 0o751
            negative.append(refused(lambda: union.restore_fresh(loaded, members, destination, retained),
                                    "existing destination"))
            duplicate = root / "duplicate"
            fixture(duplicate, duplicate=True)
            negative.append(refused(lambda: union.admission(base_dir, duplicate, retained),
                                    "duplicate inherited file even with identical bytes"))
            changed_mode = root / "mode"
            fixture(changed_mode, root_mode=0o700)
            negative.append(refused(lambda: union.admission(base_dir, changed_mode, retained),
                                    "inherited directory mode change"))
            unsafe = root / "unsafe"
            fixture(unsafe, unsafe=True)
            negative.append(refused(lambda: union.admission(base_dir, unsafe, retained),
                                    "unsafe member pathname"))
            good_base_bytes = (base_dir / "capsule.json").read_bytes()
            (base_dir / "capsule.json").write_bytes(good_base_bytes + b"\n")
            negative.append(refused(lambda: union.admission(base_dir, delta_dir, retained),
                                    "wrong fixed base identity"))
            (base_dir / "capsule.json").write_bytes(good_base_bytes)
            corrupted = root / "corrupted"
            fixture(corrupted)
            part = corrupted / "payload.tar.gz.part-000"
            raw_part = part.read_bytes()
            part.write_bytes(bytes([raw_part[0] ^ 1]) + raw_part[1:])
            unborn = root / "unborn"
            def admit_then_restore():
                checked, union_rows, _ = union.admission(base_dir, corrupted, retained)
                union.restore_fresh(checked, union_rows, unborn, retained)
            negative.append(refused(admit_then_restore, "corrupted delta before destination creation"))
            assert not unborn.exists()
            changed = root / "changed-after-admission"
            fixture(changed)
            admitted, union_rows, _ = union.admission(base_dir, changed, retained)
            target_part = changed / "payload.tar.gz.part-000"
            target_part.write_bytes(target_part.read_bytes()[:-1])
            negative.append(refused(lambda: union.restore_fresh(admitted, union_rows, root / "partial", retained),
                                    "changed archive during restoration"))
        finally:
            union.BASE_PIN = original_pin
    print(json.dumps({"status": "PASS", "positive_fixture": "joint bytes/names/modes and fresh restoration",
                      "negative_controls": negative, "new_guest_executions": 0,
                      "new_native_calls": 0, "new_compiler_invocations": 0}, sort_keys=True))


if __name__ == "__main__":
    main()

