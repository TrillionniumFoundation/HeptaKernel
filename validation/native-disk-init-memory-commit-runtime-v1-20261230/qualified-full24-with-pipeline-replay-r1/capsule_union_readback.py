#!/usr/bin/env python3
"""Read both fixed runtime103 and incremental runtime104 evidence capsules.

This utility verifies bytes, names and modes. It never runs a native subject,
compiler, guest, or semantic validator. Optional restoration requires an absent
destination and preserves original report paths without rewriting them.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import tarfile

BLOCK = 1024 * 1024
PART_LIMIT = 8388480
SCHEMA = "heptakernel.cold-memory-evidence-delta.v1"
SOURCE_COMMIT = "450a7dafa9d8e6957291b7597082ba612afea89d"
BASE_PIN = {
    "publication_commit": "879c6517cf27806cf561b72135722c1392ec5873",
    "repository_path": "validation/native-disk-init-paging-config-runtime-v1-20261230/qualified-full24-r1",
    "capsule_index": {"bytes": 5109, "sha256": "034707b2a11d1603d0f4367c3a7669c45353596b9a4b3e2e5ca1ac148935be0d"},
    "gzip": {"bytes": 263951435, "sha256": "7094bcff84473782ba0f36573b0acca735b6fe5e6f966869f9014c7bb3824cb0"},
    "tar": {"bytes": 1666078720, "sha256": "18b47d7826373d410947a1fe2f74e0b488624432cb3849d8ac73c1d84987bb91"},
    "member_manifest": {"bytes": 1587546, "sha256": "cf5a17ab9309b87f25ee0ada33d11dcc9020e55e9f41fb93292008ae350c5123"},
}
READER_PIN = {"bytes": 12066, "sha256": "719c195b0dabd335108da042e4edbb6b11e891e256d1c3cf3f91af92512deec7"}


def require(value, message):
    if not value:
        raise ValueError(message)


def helpers(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    require({"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()} == READER_PIN,
            "retained reader identity")
    spec = importlib.util.spec_from_file_location("_retained_capsule_reader", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def scalar_identity(row):
    return {key: row[key] for key in ("bytes", "sha256")}


def digest_field(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def load_base(directory, retained):
    directory = Path(directory).resolve(strict=True)
    require(retained.file_identity(directory / "capsule.json") == BASE_PIN["capsule_index"],
            "fixed base capsule index identity")
    directory, index, manifest = retained.load(directory)
    require(index["source_commit"] == SOURCE_COMMIT, "base source commit")
    require(index["gzip"] == BASE_PIN["gzip"] and index["tar"] == BASE_PIN["tar"],
            "fixed base archive identity")
    require(scalar_identity(index["member_manifest"]) == BASE_PIN["member_manifest"],
            "fixed base member manifest identity")
    return directory, index, manifest


def validate_delta_structure(directory, index, retained):
    directory = Path(directory).resolve(strict=True)
    require(index["schema"] == SCHEMA and index["source_commit"] == SOURCE_COMMIT, "delta schema/source")
    require(index["base_dependency"] == BASE_PIN, "fixed published base dependency")
    require(index["maximum_part_bytes"] == PART_LIMIT, "delta part ceiling")
    parts = index["parts"]
    require(isinstance(parts, list) and 1 <= len(parts) <= 1000, "delta part count")
    for number, row in enumerate(parts):
        require(set(row) == {"name", "bytes", "sha256"}, "delta part fields")
        require(row["name"] == "payload.tar.gz.part-" + str(number).zfill(3), "delta part order")
        require(type(row["bytes"]) is int and 0 < row["bytes"] <= PART_LIMIT and
                digest_field(row["sha256"]), "delta part identity fields")
        require(retained.file_identity(directory / row["name"]) == scalar_identity(row),
                "delta part identity")
    for key in ("tar", "gzip"):
        row = index[key]
        require(set(row) == {"bytes", "sha256"} and type(row["bytes"]) is int and
                row["bytes"] > 0 and digest_field(row["sha256"]), "archive identity fields")
    require(index["tar"]["bytes"] <= 8 * 1024 ** 3, "delta tar ceiling")
    require(sum(r["bytes"] for r in parts) == index["gzip"]["bytes"], "delta compressed total")
    row = index["member_manifest"]
    require(set(row) == {"name", "bytes", "sha256", "raw_bytes", "raw_sha256"} and
            row["name"] == "members.json.gz" and type(row["raw_bytes"]) is int and
            0 < row["raw_bytes"] <= 64 * BLOCK and digest_field(row["raw_sha256"]),
            "delta member manifest fields")
    require(retained.file_identity(directory / row["name"]) == scalar_identity(row),
            "delta member manifest identity")
    with gzip.open(directory / row["name"], "rb") as stream:
        raw = stream.read(64 * BLOCK + 1)
    require(len(raw) == row["raw_bytes"] and hashlib.sha256(raw).hexdigest() == row["raw_sha256"],
            "decoded delta member manifest identity")
    manifest = retained.parse(raw)
    require(manifest["schema"] == SCHEMA + ".members" and manifest["source_commit"] == SOURCE_COMMIT,
            "delta member schema/source")
    require(manifest["original_absolute_root"] == index["original_absolute_root"], "delta root binding")
    root = Path(manifest["original_absolute_root"])
    require(root.is_absolute() and str(root) == manifest["original_absolute_root"] and
            ".." not in root.parts, "absolute captured root")
    members = manifest["members"]
    require(isinstance(members, dict) and 1 <= len(members) <= 100000 and "payload" in members,
            "delta member inventory")
    for name, member in members.items():
        path = retained.safe(name)
        require(path.parts[0] == "payload", "delta payload prefix")
        require(member["kind"] in ("directory", "file") and type(member["mode"]) is int and
                0 <= member["mode"] <= 0o777, "delta member type/mode")
        if member["kind"] == "directory":
            require(set(member) == {"kind", "mode"}, "directory identity fields")
        else:
            require(set(member) == {"kind", "mode", "bytes", "sha256"} and
                    type(member["bytes"]) is int and member["bytes"] >= 0 and
                    digest_field(member["sha256"]), "file identity fields")
        if name != "payload":
            parent = members.get(str(path.parent))
            require(parent is not None and parent["kind"] == "directory", "delta parent missing")
    require(members["payload"]["kind"] == "directory", "delta root directory")
    files = sum(r["kind"] == "file" for r in members.values())
    directories = len(members) - files
    payload = sum(r.get("bytes", 0) for r in members.values())
    require(files == manifest["files"] == index["payload_files"] and
            directories == manifest["directories"] == index["payload_directories"] and
            payload == manifest["payload_bytes"] == index["payload_bytes"], "delta inventory totals")
    return directory, index, manifest


def load_delta(directory, retained):
    directory = Path(directory).resolve(strict=True)
    index = retained.parse((directory / "capsule.json").read_bytes())
    require(index["status"] == "BYTE_MODE_READBACK_PASS", "delta is not admitted")
    return validate_delta_structure(directory, index, retained)


def union_members(base_manifest, delta_manifest):
    require(base_manifest["original_absolute_root"] == delta_manifest["original_absolute_root"],
            "base and delta captured roots differ")
    merged = dict(base_manifest["members"])
    duplicates = set(merged).intersection(delta_manifest["members"])
    for name in duplicates:
        row = delta_manifest["members"][name]
        require(row["kind"] == "directory" and merged[name] == row,
                "delta may share only unchanged directories; inherited file duplicate refused")
    merged.update(delta_manifest["members"])
    return dict(sorted(merged.items()))


def admission(base_capsule, delta_capsule, retained, candidate_index=None):
    base = load_base(base_capsule, retained)
    delta = (load_delta(delta_capsule, retained) if candidate_index is None else
             validate_delta_structure(delta_capsule, candidate_index, retained))
    members = union_members(base[2], delta[2])
    base_readback = retained.walk_archive(*base)
    delta_readback = retained.walk_archive(*delta)
    receipt = {
        "status": "BYTE_MODE_READBACK_PASS",
        "base_dependency": BASE_PIN,
        "base_readback": base_readback,
        "delta_readback": delta_readback,
        "union_files": sum(r["kind"] == "file" for r in members.values()),
        "union_directories": sum(r["kind"] == "directory" for r in members.values()),
        "union_payload_bytes": sum(r.get("bytes", 0) for r in members.values()),
        "inherited_files_duplicated_or_replaced": 0,
        "all_bytes_names_modes_verified": True,
        "new_compiler_invocations": 0, "new_native_calls": 0, "new_guest_executions": 0,
        "original_semantic_verifiers_reexecuted": False,
    }
    return (base, delta), members, receipt


def write_admitted_archive(loaded, destination, created, retained):
    directory, index, manifest = loaded
    seen, payload_bytes = set(), 0
    chain = retained.PartStream(directory, index["parts"])
    with chain, gzip.GzipFile(fileobj=chain, mode="rb") as gz:
        counted = retained.CountStream(gz, index["tar"]["bytes"])
        with tarfile.open(fileobj=counted, mode="r|") as archive:
            for member in archive:
                name = member.name
                retained.safe(name)
                require(name in manifest["members"] and name not in seen, "restoration member inventory")
                row = manifest["members"][name]
                require(not member.issparse() and member.mode == row["mode"] and
                        member.uid == member.gid == member.mtime == 0 and
                        member.uname == member.gname == "", "restoration member metadata")
                target = destination.joinpath(*PurePosixPath(name).parts[1:])
                if row["kind"] == "directory":
                    require(member.type == tarfile.DIRTYPE and member.size == 0, "restoration directory type")
                    if name in created:
                        require(created[name] == row and stat.S_ISDIR(target.lstat().st_mode),
                                "shared restoration directory changed")
                    else:
                        require(name != "payload", "restoration root missing")
                        target.mkdir(mode=0o700)
                        created[name] = row
                else:
                    require(name not in created and member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and
                            member.size == row["bytes"], "restoration file type/duplicate")
                    source = archive.extractfile(member)
                    require(source is not None, "restoration file stream")
                    digest, total = hashlib.sha256(), 0
                    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                    with os.fdopen(fd, "wb") as sink:
                        while block := source.read(BLOCK):
                            total += len(block)
                            require(total <= row["bytes"], "restoration file exceeds declared size")
                            digest.update(block)
                            sink.write(block)
                        require(total == row["bytes"] and digest.hexdigest() == row["sha256"],
                                "restoration file content")
                        sink.flush()
                        os.fchmod(sink.fileno(), row["mode"])
                    payload_bytes += total
                    created[name] = row
                seen.add(name)
        while block := counted.read(BLOCK):
            require(not any(block), "restoration trailing tar bytes")
        require(chain.read(1) == b"", "restoration trailing compressed data")
        require(chain.total == index["gzip"]["bytes"] and chain.digest.hexdigest() == index["gzip"]["sha256"],
                "restoration gzip identity")
        require(counted.total == index["tar"]["bytes"] and counted.digest.hexdigest() == index["tar"]["sha256"],
                "restoration tar identity")
    require(seen == set(manifest["members"]) and payload_bytes == manifest["payload_bytes"],
            "restoration complete inventory")


def restored_snapshot(destination, retained):
    rows = {}
    def walk(path, name):
        mode = path.lstat().st_mode
        require(stat.S_IMODE(mode) <= 0o777, "restored special permission bits")
        if stat.S_ISDIR(mode):
            rows[name] = {"kind": "directory", "mode": stat.S_IMODE(mode)}
            for child in sorted(path.iterdir()):
                walk(child, name + "/" + child.name)
        else:
            require(stat.S_ISREG(mode), "restored symlink or special entry")
            rows[name] = {"kind": "file", "mode": stat.S_IMODE(mode), **retained.file_identity(path)}
    walk(destination, "payload")
    return dict(sorted(rows.items()))


def restore_fresh(loaded, members, destination, retained):
    destination = Path(destination)
    require(destination.is_absolute() and destination == destination.resolve() and
            destination.parent == destination.parent.resolve(strict=True), "canonical destination parent")
    require(not os.path.lexists(destination), "restoration destination must be absent")
    payload = sum(r.get("bytes", 0) for r in members.values())
    require(shutil.disk_usage(destination.parent).free >= payload + 64 * BLOCK, "restoration free storage")
    destination.mkdir(mode=0o700)
    created = {"payload": members["payload"]}
    for item in loaded:
        write_admitted_archive(item, destination, created, retained)
    require(created == members, "restored union inventory")
    expected_private = {name: ({**row, "mode": 0o700} if row["kind"] == "directory" else row)
                        for name, row in members.items()}
    require(restored_snapshot(destination, retained) == expected_private, "restored private tree readback")
    for name in sorted(members, key=lambda n: (-len(PurePosixPath(n).parts), n)):
        row = members[name]
        if row["kind"] == "directory":
            destination.joinpath(*PurePosixPath(name).parts[1:]).chmod(row["mode"])
    require(restored_snapshot(destination, retained) == members, "restored final byte/name/mode readback")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-capsule", type=Path, required=True)
    parser.add_argument("--capsule", type=Path, required=True)
    parser.add_argument("--extract-to", type=Path)
    args = parser.parse_args()
    retained = helpers(Path(__file__).resolve().with_name("capsule_readback_v1.py"))
    loaded, members, receipt = admission(args.base_capsule, args.capsule, retained)
    if args.extract_to is not None:
        restore_fresh(loaded, members, args.extract_to, retained)
        receipt["restored_to"] = str(args.extract_to)
        receipt["original_absolute_report_root"] = loaded[0][1]["original_absolute_root"]
        receipt["absolute_report_paths_rewritten"] = False
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()

