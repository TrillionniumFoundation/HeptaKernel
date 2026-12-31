#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reassemble and strictly read this capsule as data; execute no retained image."""
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Capsule data verification requires assertions")
sys.dont_write_bytecode = True
import argparse
import hashlib
import json
import lzma
from pathlib import Path
import re
import stat
import types

CAPSULE_SHA = "b1bc25c3804d7d0fabb4b3b82889b3fe3faef9c048b660176fd3f4df8a110ba9"
READER_SHA = "8d22196a3d3f90047221f707fd203f5b71d9e33024d4914c9e88b590903ed57a"

def require(condition, message):
    if not condition:
        raise ValueError(message)

def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob_sha1=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())

def bound_file(root, row):
    path = root / row["path"]
    require(path.resolve(strict=True).is_relative_to(root), "Capsule input path")
    state = path.lstat()
    require(stat.S_ISREG(state.st_mode) and state.st_nlink == 1 and not path.is_symlink(), "Ordinary capsule input")
    raw = path.read_bytes()
    actual = identity(raw)
    require(all(actual[key] == row[key] for key in ("bytes", "sha256", "git_blob_sha1")), "Capsule input bytes")
    if "mode" in row:
        require(stat.S_IMODE(state.st_mode) == row["mode"], "Capsule file mode")
    return raw

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capsule", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = args.capsule.resolve(strict=True)
    output = args.output.resolve()
    require(not output.exists(), "Fresh verification directory required")
    manifest_raw = (root / "capsule.json").read_bytes()
    require(hashlib.sha256(manifest_raw).hexdigest() == CAPSULE_SHA, "Fixed capsule manifest")
    manifest = json.loads(manifest_raw)
    require(manifest["schema"] == "heptakernel.atomic32-core-native-capsule.v1", "Capsule schema")
    reader_raw = bound_file(root, manifest["strict_data_reader"])
    require(hashlib.sha256(reader_raw).hexdigest() == READER_SHA, "Original strict-reader identity")
    reader = types.ModuleType("_atomic32_strict_archive_data_only")
    reader.__file__ = str(root / manifest["strict_data_reader"]["path"])
    exec(compile(reader_raw, reader.__file__, "exec", dont_inherit=True), reader.__dict__)
    require(reader.parse(manifest_raw) == manifest, "Strict manifest JSON")
    archive_name = manifest["archive"]["name"]
    reader.safe(archive_name)
    require("/" not in archive_name, "Archive basename")
    output.mkdir(parents=True, mode=0o700)
    archive = output / archive_name
    digest = hashlib.sha256()
    offset = 0
    with archive.open("xb") as sink:
        for number, part in enumerate(manifest["parts"]):
            require(part["path"] == "parts/archive.part%04d" % number and part["offset"] == offset, "Ordered complete parts")
            raw = bound_file(root, part)
            require(0 < len(raw) <= 1048560, "Part length")
            if number + 1 < len(manifest["parts"]):
                require(len(raw) == 1048560, "Interior part length")
            sink.write(raw)
            digest.update(raw)
            offset += len(raw)
    require(offset == manifest["archive"]["bytes"] and digest.hexdigest() == manifest["archive"]["sha256"],
            "Complete archive identity")
    compressed = bound_file(root, manifest["compressed_index"])
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
    index_raw = decoder.decompress(compressed, max_length=manifest["original_index"]["bytes"] + 1)
    require(decoder.eof and not decoder.unused_data, "Complete single XZ index stream")
    require(identity(index_raw) == manifest["original_index"], "Exact original index bytes")
    index_path = output / "archive-index.json"
    with index_path.open("xb") as stream:
        stream.write(index_raw)
    index = reader.parse(index_raw)
    require(index["schema"] == "heptakernel.production-entry-ci-archive.v3" and
            index["status"] == "ARCHIVE_READBACK_PASS" and index["archive_phase"] == "final", "Original index status")
    require(index["archive"] == archive_name and index["bytes"] == offset and
            index["sha256"] == digest.hexdigest(), "Original index archive binding")
    rows = index["files"]
    require(type(rows) is dict and 0 < len(rows) <= reader.MAX_MEMBERS, "Bounded member inventory")
    require(len(rows) == index["members"] == manifest["archive_members"], "Member count")
    require(type(index["root_mode"]) is int and 0 <= index["root_mode"] <= 0o777 and
            index["root_mode"] == manifest["root_mode"], "Root mode")
    total = 0
    for name, row in rows.items():
        reader.safe(name)
        require(type(row["mode"]) is int and 0 <= row["mode"] <= 0o777, "Member mode")
        if row["kind"] == "directory":
            require(set(row) == {"kind", "mode"}, "Directory row")
        else:
            require(row["kind"] == "file" and set(row) == {"kind", "mode", "bytes", "sha256"}, "File row")
            require(type(row["bytes"]) is int and 0 <= row["bytes"] <= reader.MAX_PAYLOAD_BYTES, "File byte bound")
            require(re.fullmatch("[0-9a-f]{64}", row["sha256"]) is not None, "File SHA256")
            total += row["bytes"]
        for parent in Path(name).parents:
            if str(parent) != ".":
                require(parent.as_posix() in rows and rows[parent.as_posix()]["kind"] == "directory", "Indexed parent")
    require(0 < total <= reader.MAX_PAYLOAD_BYTES and total == manifest["uncompressed_file_bytes"], "Payload bound")
    visited = reader.visit_archive(archive, rows)
    require(visited == dict(members=manifest["archive_members"], bytes=total), "Strict streaming readback")
    result = dict(schema="heptakernel.atomic32-native-capsule-data-readback.v1", status="PASS",
        capsule=identity(manifest_raw), archive=dict(path=str(archive), bytes=offset, sha256=digest.hexdigest()),
        original_index=dict(path=str(index_path), **identity(index_raw)),
        strict_reader=identity(reader_raw), archive_members=visited["members"], original_file_bytes=visited["bytes"],
        all_member_bytes_and_modes_verified=True, complete_tar_and_xz_stream_termination_verified=True,
        extracted_member_files=False, retained_programs_executed=False,
        new_hia_compiler_invocations=0, new_c_compiler_invocations=0, new_native_subject_calls=0,
        new_provider_qualification_invocations=0, new_guest_executions=0)
    report = output / "report.json"
    with report.open("x") as stream:
        stream.write(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps(result, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
