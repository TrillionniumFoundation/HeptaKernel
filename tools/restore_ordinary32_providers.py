#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore fixed ordinary32 providers as data after a complete archive check.

No restored object, shared object, compiler, linker or guest is executed.
The new wait4 candidate is a separate input to the next preparation stage.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import os
from pathlib import Path
import re
import stat
import sys
import time

INPUTS = json.loads(r'''{
  "archive": {
    "path": "validation/native-disk-init-runtime-20261211/cache-evidence.tar.xz",
    "bytes": 918416,
    "sha256": "18b6ab1bafb1ae86237b43be09ff783d4c9b32387e338b9ef1b563eb853c94e0",
    "git_blob": "91ff69e5dc32f3dda9c8e6e3ffc7ef157adfa39e"
  },
  "index": {
    "path": "validation/native-disk-init-runtime-20261211/cache-artifact-index.json",
    "bytes": 387992,
    "sha256": "7f2f5a64e3710b95bedde3b584be730efb4b70e5fc04613f2713218944466ed9",
    "git_blob": "e417b5f3f48feb47c138698069c5ddfcd2fd2900"
  },
  "dependencies": {
    "path": "validation/ordinary32-provider-recovery-8180/recovery-dependencies.json",
    "bytes": 47703,
    "sha256": "639c35f6c8d49fd14593796a4f13b9ab51f88d6c0d87f9685d5b9822ad7b6687",
    "git_blob": "a3c4f05fcdc4cac1ad367c9bc3ff4d46e6188b09"
  }
}''')
SOURCE_PATH = "tools/restore_ordinary32_providers.py"
SCHEMA = "heptakernel.ordinary32-provider-restoration.v1"
MAX_EXPANDED = 64 * 1024 * 1024
MAX_DECODER_MEMORY = 128 * 1024 * 1024
MAX_MEMBER = 2 * 1024 * 1024
MAX_METADATA = 64 * 1024
MAX_HEADERS = 8192
MAX_REPORT = 2 * 1024 * 1024
MAX_OUTPUT = 4 * 1024 * 1024
FAILURE_RESERVE = 8192
MAX_SECONDS = 90
EXPECTED_FILES = 1583
EXPECTED_BYTES = 52818184
SELECTED_FILES = 33
SELECTED_BYTES = 1437200
COPY_MODE = 0o600
IDENTITY_KEYS = ("bytes", "sha256", "git_blob")


class RecoveryError(ValueError):
    pass


def need(value, message):
    if not value:
        raise RecoveryError(message)


def identity(raw):
    need(type(raw) is bytes, "identity requires complete bytes")
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(
                b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw
            ).hexdigest()}


def exact_identity(row):
    return {key: row[key] for key in IDENTITY_KEYS}


def tick(ctx):
    need(time.monotonic() <= ctx["deadline"], "data-restoration deadline")


def json_data(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "duplicate JSON key")
            result[key] = value
        return result

    def constant(value):
        raise RecoveryError("non-finite JSON value: " + value)

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def safe_name(name):
    need(type(name) is str and 0 < len(name) <= 512, "bounded relative name")
    need(re.fullmatch(r"[A-Za-z0-9._/-]+", name) is not None,
         "ASCII relative name")
    need(not name.startswith("/") and
         all(part not in ("", ".", "..") for part in name.split("/")),
         "no absolute, empty, dot or parent path components")
    return name


def canonical_root(path):
    path = Path(path)
    need(path.is_absolute(), "absolute directory required")
    resolved = path.resolve(strict=True)
    need(resolved == path and path.is_dir() and not path.is_symlink(),
         "canonical existing directory")
    return path


def checked_path(root, name):
    safe_name(name)
    path = root
    for part in name.split("/"):
        path = path / part
        need(not path.is_symlink(), "no input path symlink: " + name)
    need(path.resolve(strict=True) == path, "canonical complete input path")
    return path


def stable_fields(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_size,
            st.st_mtime_ns, st.st_ctime_ns)


def read_regular(path, limit, ctx):
    tick(ctx)
    path = Path(path)
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and not path.is_symlink() and
         0 <= before.st_size <= limit, "bounded regular input: " + str(path))
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        need(stable_fields(opened) == stable_fields(before), "stable opened file")
        chunks, total = [], 0
        while True:
            tick(ctx)
            chunk = os.read(fd, min(65536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            need(total <= limit, "complete input exceeds cap")
        after_fd = os.fstat(fd)
    finally:
        os.close(fd)
    after_path = path.lstat()
    need(stable_fields(before) == stable_fields(after_fd) ==
         stable_fields(after_path), "input changed during complete read")
    raw = b"".join(chunks)
    need(len(raw) == before.st_size, "complete physical file size")
    tick(ctx)
    return raw, {"mode": stat.S_IMODE(before.st_mode), **identity(raw)}


def admit_inputs(repo, ctx):
    result = {}
    for role, fixed in INPUTS.items():
        path = checked_path(repo, fixed["path"])
        raw, observed = read_regular(path, fixed["bytes"], ctx)
        need(exact_identity(observed) == exact_identity(fixed),
             "fixed complete input identity: " + role)
        ctx["input_rows"][role] = {"path": fixed["path"], **observed}
        result[role] = raw
    source, observed = read_regular(
        checked_path(repo, SOURCE_PATH), 128 * 1024, ctx)
    need(Path(__file__).resolve(strict=True) ==
         checked_path(repo, SOURCE_PATH), "running source is the selected file")
    ctx["input_rows"]["restorer_source"] = {"path": SOURCE_PATH, **observed}
    result["restorer_source"] = source
    return result


def recheck_inputs(repo, initial, ctx):
    for role, row in ctx["input_rows"].items():
        raw, observed = read_regular(
            checked_path(repo, row["path"]), row["bytes"], ctx)
        need(raw == initial[role] and observed ==
             {key: row[key] for key in ("mode", *IDENTITY_KEYS)},
             "complete input changed after restoration: " + role)


def select_manifest(index_raw, dependency_raw):
    manifest = json_data(index_raw)
    need(type(manifest) is dict and manifest.get("schema") ==
         "heptakernel.disk-init-cache-artifact-index.v1" and
         manifest.get("all_regular_files_read_back") is True and
         type(manifest.get("files")) is int and
         manifest["files"] == EXPECTED_FILES and
         type(manifest.get("uncompressed_bytes")) is int and
         manifest["uncompressed_bytes"] == EXPECTED_BYTES,
         "fixed complete manifest declaration")
    rows = manifest.get("members")
    need(type(rows) is list and len(rows) == EXPECTED_FILES,
         "all1583 manifest rows")
    expected, ancestors = {}, set()
    for row in rows:
        need(type(row) is dict and set(row) ==
             {"path", "bytes", "mode", "sha256"}, "exact original member fields")
        name = safe_name(row["path"])
        need(name not in expected and type(row["bytes"]) is int and
             0 <= row["bytes"] <= MAX_MEMBER and row["mode"] in ("0644", "0755")
             and type(row["sha256"]) is str and
             re.fullmatch(r"[0-9a-f]{64}", row["sha256"]) is not None,
             "unique bounded original member identity")
        expected[name] = row
        parts = name.split("/")
        for length in range(1, len(parts)):
            ancestors.add("/".join(parts[:length]))
    need(sum(row["bytes"] for row in expected.values()) == EXPECTED_BYTES,
         "complete regular-byte sum")
    need(not set(expected).intersection(ancestors),
         "no regular file is another member's parent")

    dependency = json_data(dependency_raw)
    need(dependency.get("schema") ==
         "heptakernel.ordinary32-provider-recovery-dependencies.v1",
         "fixed dependency schema")
    archive = dependency["compressed_archive"]
    need({key: archive[key] for key in IDENTITY_KEYS} ==
         exact_identity(INPUTS["archive"]) and
         archive["manifest_git_blob"] == INPUTS["index"]["git_blob"] and
         archive["manifest_path"] == INPUTS["index"]["path"],
         "dependency binds the complete original archive and index")
    selection = dependency["mandatory_selection"]
    providers, gates = selection["providers"], selection["gates"]
    need(type(providers) is list and len(providers) == 31 and
         [row["index"] for row in providers] ==
         [index for index in range(32) if index != 26],
         "exact ordered31 original provider positions")
    need(type(gates) is list and len(gates) == 2 and
         [row["role"] for row in gates] == ["gate.o", "gate.so"],
         "two original gates as data")
    selected = {}
    for row in providers + gates:
        name = safe_name(row["archive_member"])
        need(name in expected and name not in selected,
             "exact unique selected archive member")
        fixed = expected[name]
        need(all(row[key] == fixed[key] for key in ("bytes", "mode", "sha256")),
             "selected member equals the full original index")
        selected[name] = row
    need(selection["files"] == len(selected) == SELECTED_FILES and
         selection["bytes"] == sum(row["bytes"] for row in selected.values())
         == SELECTED_BYTES, "33selected files and complete byte sum")
    need(providers[28]["index"] == 29 and providers[28]["sha256"] ==
         "0d11cb3f017fac9907f0ea80262c8bd485a2bf50eaf9fc1dbefad68226e0d283"
         and providers[30]["index"] == 31 and providers[30]["sha256"] ==
         "54b66119a893daf23f74eed527a13e07f79bf5275d952f4fec8175de216ca104",
         "ordinary32 retains the old plan and start-stack objects")
    return expected, ancestors, selected, providers, gates


def tar_string(field, label):
    cut = field.find(b"\0")
    if cut < 0:
        value = field
    else:
        value = field[:cut]
        need(field[cut:] == bytes(len(field) - cut),
             "zero terminated TAR " + label)
    try:
        return value.decode("ascii")
    except UnicodeDecodeError as exc:
        raise RecoveryError("non-ASCII TAR " + label) from exc


def tar_octal(field, label):
    value = field.strip(b"\0 ")
    need(value and re.fullmatch(rb"[0-7]+", value) is not None,
         "ordinary octal TAR " + label)
    return int(value, 8)


def parse_header(header):
    need(len(header) == 512, "whole TAR header")
    wanted = tar_octal(header[148:156], "checksum")
    need(wanted == sum(header[:148]) + 8 * 32 + sum(header[156:]),
         "unsigned TAR header checksum")
    fmt = header[257:265]
    need(fmt in (b"ustar\x0000", b"ustar  \0"), "USTAR/PAX or GNU TAR header")
    name = tar_string(header[:100], "name")
    need(name and re.fullmatch(r"[A-Za-z0-9._/@-]+", name) is not None and
         not name.startswith("/") and ".." not in name.split("/"),
         "relative ordinary TAR header name")
    mode = tar_octal(header[100:108], "mode")
    need(mode <= 0o777, "TAR mode has ordinary permission bits only")
    for field, label in ((header[108:116], "uid"), (header[116:124], "gid"),
                         (header[136:148], "mtime")):
        tar_octal(field, label)
    size = tar_octal(header[124:136], "size")
    link = tar_string(header[157:257], "link target")
    need(link == "", "TAR links are not accepted")
    tar_string(header[265:297], "owner name")
    tar_string(header[297:329], "group name")
    if fmt == b"ustar\x0000":
        prefix = tar_string(header[345:500], "prefix")
        name = prefix + "/" + name if prefix else name
        need(header[500:] == bytes(12), "zero USTAR reserved header tail")
    else:
        need(header[345:] == bytes(167),
             "ordinary GNU header without sparse/incremental fields")
    return {"name": name, "mode": mode, "bytes": size, "type": header[156:157]}


def local_pax(raw):
    need(0 < len(raw) <= MAX_METADATA, "bounded local PAX records")
    records, offset = {}, 0
    while offset < len(raw):
        space = raw.find(b" ", offset, min(len(raw), offset + 12))
        need(space > offset, "complete PAX decimal length")
        length_raw = raw[offset:space]
        need(re.fullmatch(rb"[1-9][0-9]*", length_raw) is not None,
             "canonical PAX decimal length")
        length = int(length_raw)
        end = offset + length
        need(end <= len(raw) and end > space + 3 and raw[end - 1:end] == b"\n",
             "complete PAX record boundary")
        body = raw[space + 1:end - 1]
        need(b"=" in body and b"\0" not in body, "PAX key/value")
        key_raw, value_raw = body.split(b"=", 1)
        try:
            key, value = key_raw.decode("ascii"), value_raw.decode("ascii")
        except UnicodeDecodeError as exc:
            raise RecoveryError("ASCII local PAX metadata") from exc
        need(key not in records and key in ("path", "mtime", "atime", "ctime"),
             "unique supported local PAX key")
        if key == "path":
            need(len(value) <= 512 and value, "bounded PAX path")
        else:
            need(len(value) <= 64 and
                 re.fullmatch(r"-?[0-9]+(?:\.[0-9]+)?", value) is not None,
                 "finite decimal PAX timestamp")
        records[key] = value
        offset = end
    need(offset == len(raw), "whole PAX payload")
    return records


def canonical_member_name(raw, directory):
    need(type(raw) is str and raw and "\\" not in raw and "\0" not in raw,
         "TAR member name")
    need(not raw.startswith("/"), "relative TAR member name")
    if raw in (".", "./"):
        need(directory, "root name is a directory only")
        return "."
    name = raw[2:] if raw.startswith("./") else raw
    if directory and name.endswith("/"):
        name = name[:-1]
    return safe_name(name)


def parse_archive(archive_raw, expected, ancestors, selected, ctx):
    need(identity(archive_raw) == exact_identity(INPUTS["archive"]),
         "whole fixed archive before decompression")
    tick(ctx)
    decoder = lzma.LZMADecompressor(
        format=lzma.FORMAT_XZ, memlimit=MAX_DECODER_MEMORY)
    expanded = decoder.decompress(archive_raw, max_length=MAX_EXPANDED + 1)
    tick(ctx)
    need(decoder.eof and decoder.unused_data == b"" and
         len(expanded) <= MAX_EXPANDED and len(expanded) % 512 == 0,
         "single complete bounded XZ stream and whole TAR records")
    seen, directories, keep = {}, {}, {}
    physical_headers = []
    offset, regular_bytes, extension = 0, 0, None
    while True:
        tick(ctx)
        need(offset + 512 <= len(expanded), "complete TAR header or EOF")
        header = expanded[offset:offset + 512]
        if header == bytes(512):
            need(extension is None, "no dangling local metadata before EOF")
            need(offset + 1024 <= len(expanded) and
                 expanded[offset:] == bytes(len(expanded) - offset),
                 "two zero EOF records and all-zero trailing TAR bytes")
            break
        need(len(physical_headers) < MAX_HEADERS, "bounded physical header count")
        info = parse_header(header)
        kind, size = info["type"], info["bytes"]
        need(kind in (b"0", b"\0", b"5", b"x", b"L"),
             "only regular files, directories and local metadata; no links/devices/sparse/global headers")
        limit = MAX_METADATA if kind in (b"x", b"L") else MAX_MEMBER
        need(size <= limit, "bounded TAR member payload")
        start, end = offset + 512, offset + 512 + size
        padded_end = start + ((size + 511) // 512) * 512
        need(padded_end <= len(expanded) and
             expanded[end:padded_end] == bytes(padded_end - end),
             "complete payload and zero TAR member padding")
        data = expanded[start:end]
        physical_headers.append({
            "offset": offset, "header_sha256": hashlib.sha256(header).hexdigest(),
            "type": "regular" if kind in (b"0", b"\0") else
                    {b"5": "directory", b"x": "local-pax", b"L": "local-long-name"}[kind],
            "payload_bytes": size})
        if kind in (b"x", b"L"):
            need(extension is None, "at most one local metadata header per member")
            if kind == b"x":
                records = local_pax(data)
                extension = {"path": records.get("path"),
                             "kind": "local-pax", "header_offset": offset}
            else:
                cut = data.find(b"\0")
                need(cut > 0 and data[cut:] == bytes(len(data) - cut),
                     "complete zero-terminated GNU long-name payload")
                extension = {"path": tar_string(data, "long name"),
                             "kind": "local-long-name", "header_offset": offset}
            offset = padded_end
            continue

        effective = extension["path"] if extension and extension["path"] is not None else info["name"]
        local = extension
        extension = None
        name = canonical_member_name(effective, kind == b"5")
        need(name not in seen and name not in directories,
             "unique effective TAR member path")
        if kind == b"5":
            need(size == 0 and (name == "." or name in ancestors),
                 "only expected ancestor directories")
            directories[name] = {"original_mode": "%04o" % info["mode"],
                                 "header_offset": offset}
        else:
            need(name in expected, "exact original regular member set")
            fixed = expected[name]
            need(size == fixed["bytes"] and info["mode"] == int(fixed["mode"], 8),
                 "exact original regular size/mode")
            observed = identity(data)
            need(observed["sha256"] == fixed["sha256"],
                 "whole original member SHA256: " + name)
            seen[name] = {**observed, "original_mode": fixed["mode"],
                          "header_offset": offset, "payload_offset": start,
                          "local_metadata": local}
            regular_bytes += size
            ctx["regular_files_seen"] = len(seen)
            ctx["regular_bytes_seen"] = regular_bytes
            if name in selected:
                keep[name] = data
        offset = padded_end
    need(set(seen) == set(expected) and len(seen) == EXPECTED_FILES and
         regular_bytes == EXPECTED_BYTES, "all1583 exact original files and bytes")
    need(set(keep) == set(selected) and
         sum(len(data) for data in keep.values()) == SELECTED_BYTES,
         "all33 selected complete member bytes")
    ctx["all_original_members_verified"] = True
    verification = {
        "archive": identity(archive_raw), "expanded_tar": identity(expanded),
        "regular_files": len(seen), "regular_bytes": regular_bytes,
        "all_regular_files": seen, "directories": directories,
        "physical_headers": physical_headers, "eof_offset": offset,
        "trailing_zero_bytes": len(expanded) - offset,
        "xz_streams": 1, "all_original_regular_modes_verified": True,
        "directory_modes_scope": "Observed ordinary permission bits; the fixed index lists regular-file modes only.",
        "all_members_verified_before_first_restore_write": True}
    return keep, verification


def open_output_root(output, repo):
    output = Path(output)
    need(output.is_absolute() and output.name not in ("", ".", ".."),
         "fresh absolute output directory")
    parent = canonical_root(output.parent)
    output = parent / output.name
    need(output != repo and repo not in output.parents,
         "fresh output must be outside repository inputs")
    need(not output.exists() and not output.is_symlink(), "output does not exist")
    os.mkdir(output, 0o700)
    fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fchmod(fd, 0o700)
        need(stat.S_IMODE(os.fstat(fd).st_mode) == 0o700, "private new output root")
    except Exception:
        os.close(fd)
        raise
    return output, fd


def write_copy(root_fd, name, raw, ctx, failure_marker=False):
    safe_name(name)
    need(type(raw) is bytes and len(raw) <= MAX_REPORT,
         "bounded complete data output")
    available = MAX_OUTPUT if failure_marker else MAX_OUTPUT - FAILURE_RESERVE
    need(ctx["written_bytes"] + len(raw) <= available,
         "physical data-output budget with independent failure-marker reserve")
    parts = name.split("/")
    directory = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            try:
                os.mkdir(part, mode=0o700, dir_fd=directory)
            except FileExistsError:
                pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY |
                            os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            os.close(directory)
            directory = child
            need(stat.S_IMODE(os.fstat(directory).st_mode) == 0o700,
                 "private output ancestor")
        fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     os.O_NOFOLLOW | os.O_CLOEXEC, COPY_MODE, dir_fd=directory)
        try:
            os.fchmod(fd, COPY_MODE)
            remaining = memoryview(raw)
            while remaining:
                written = os.write(fd, remaining)
                need(written > 0, "complete output write")
                remaining = remaining[written:]
            st = os.fstat(fd)
            need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and
                 st.st_size == len(raw) and stat.S_IMODE(st.st_mode) == COPY_MODE,
                 "new regular0600 data copy")
        finally:
            os.close(fd)
    finally:
        os.close(directory)
    ctx["written_bytes"] += len(raw)


def output_inventory(output, ctx):
    restored = output / "restored"
    need(restored.is_dir() and not restored.is_symlink(),
         "complete restored data directory")
    rows = {}
    for parent, directories, files in os.walk(restored, followlinks=False):
        for name in directories:
            path = Path(parent) / name
            st = path.lstat()
            need(stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700,
                 "private ordinary output directory")
        for name in files:
            path = Path(parent) / name
            raw, observed = read_regular(path, MAX_MEMBER, ctx)
            need(path.lstat().st_nlink == 1 and observed["mode"] == COPY_MODE,
                 "single regular0600 output copy")
            relative = path.relative_to(output).as_posix()
            safe_name(relative)
            need(relative not in rows and len(rows) < SELECTED_FILES,
                 "exact bounded restored file count")
            rows[relative] = observed
    return rows


def copy_rows(rows, keep, output, root_fd, ctx):
    result = []
    for row in rows:
        tick(ctx)
        name = row["archive_member"]
        relative = "restored/" + name
        raw = keep[name]
        write_copy(root_fd, relative, raw, ctx)
        saved, observed = read_regular(checked_path(output, relative), len(raw), ctx)
        need(saved == raw and observed["mode"] == COPY_MODE,
             "complete restored data readback")
        item = {"role": row["role"], "archive_member": name,
                "relative_path": relative, "original_mode": row["mode"],
                "copy_mode": "0600", **observed}
        if "index" in row:
            item["index"] = row["index"]
        result.append(item)
        ctx["selected_written"] += 1
    return result


def write_report(root_fd, output, report, ctx):
    need(not ctx["report_write_started"], "one immutable final report")
    ctx["report_write_started"] = True
    raw = (json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")
    write_copy(root_fd, "restore-report.json", raw, ctx)
    saved, observed = read_regular(output / "restore-report.json", MAX_REPORT, ctx)
    need(saved == raw and observed["mode"] == COPY_MODE,
         "complete immutable restoration report readback")
    return observed


def restore(repo, output):
    """Create a fresh data-only recovery directory or retain a first failure."""
    repo = canonical_root(Path(repo))
    ctx = {"deadline": time.monotonic() + MAX_SECONDS, "input_rows": {},
           "stage": "create-output", "regular_files_seen": 0,
           "regular_bytes_seen": 0, "all_original_members_verified": False,
           "selected_written": 0, "written_bytes": 0, "report_write_started": False}
    output, root_fd = open_output_root(Path(output), repo)
    report = {"schema": SCHEMA, "status": "INCOMPLETE_DATA_RESTORATION",
              "subject_calls": 0, "compiler_calls": 0, "linker_calls": 0,
              "native_calls": 0, "gate_calls": 0, "guest_calls": 0,
              "runtime_qualified": False, "default_changed": False,
              "candidate_index26_restored": False,
              "old_execution_replayed": False, "scene_continuity_claim": False,
              "requires_successful_process_exit": True,
              "handoff_failure_marker": "restore-failure.json"}
    try:
        ctx["stage"] = "admit-complete-fixed-inputs"
        inputs = admit_inputs(repo, ctx)
        report["inputs"] = ctx["input_rows"]
        ctx["stage"] = "validate-manifest-and-selection"
        expected, ancestors, selected, provider_rows, gate_rows = select_manifest(
            inputs["index"], inputs["dependencies"])
        ctx["stage"] = "validate-complete-single-xz-and-tar"
        keep, verification = parse_archive(
            inputs["archive"], expected, ancestors, selected, ctx)
        report["archive_verification"] = verification
        ctx["stage"] = "copy33-data-members"
        providers = copy_rows(provider_rows, keep, output, root_fd, ctx)
        gates = copy_rows(gate_rows, keep, output, root_fd, ctx)
        ctx["stage"] = "whole-copy-inventory-and-input-readback"
        observed = output_inventory(output, ctx)
        wanted = {row["relative_path"]: {key: row[key] for key in ("mode", *IDENTITY_KEYS)}
                  for row in providers + gates}
        need(observed == wanted and len(observed) == SELECTED_FILES and
             sum(row["bytes"] for row in observed.values()) == SELECTED_BYTES,
             "exact33 physical data copies and1437200 bytes")
        recheck_inputs(repo, inputs, ctx)
        need(set(path.name for path in output.iterdir()) == {"restored"},
             "only restored data exists before final receipt")
        report.update({
            "status": "DATA_ONLY_RESTORED", "providers": providers, "gates": gates,
            "restored_files": SELECTED_FILES, "restored_bytes": SELECTED_BYTES,
            "copy_mode": "0600", "mode": COPY_MODE,
            "all_original_members_verified": True,
            "all_members_verified_before_first_restore_write": True,
            "complete_selected_readback": True, "complete_inputs_reread_unchanged": True,
            "new_executable_copies": 0, "all_copies_are_data": True,
            "limits": {"expanded_tar_bytes": MAX_EXPANDED,
                       "decoder_memory_bytes": MAX_DECODER_MEMORY,
                       "regular_member_bytes": MAX_MEMBER,
                       "physical_header_count": MAX_HEADERS,
                       "local_metadata_bytes": MAX_METADATA,
                       "output_bytes": MAX_OUTPUT, "report_bytes": MAX_REPORT,
                       "cooperative_deadline_seconds": MAX_SECONDS},
            "qualification_boundary": "Data recovery only. No ELF or typed graph admission, original-gate call, link, native fixture, machine-stack proof or guest execution."})
        ctx["stage"] = "write-success-receipt"
        write_report(root_fd, output, report, ctx)
        return report
    except Exception as exc:
        report.update({
            "status": "FAIL_DATA_RESTORATION",
            "first_failure": {"stage": ctx["stage"], "type": type(exc).__name__,
                              "message": str(exc)},
            "progress": {key: ctx[key] for key in
                         ("regular_files_seen", "regular_bytes_seen",
                          "all_original_members_verified", "selected_written",
                          "written_bytes")},
            "retained_partial_data": True, "automatic_retry": False})
        # An independently named marker invalidates any prior success-shaped
        # report, including a report whose write completed but readback failed.
        ctx["deadline"] = time.monotonic() + 5
        report_error = None
        if not ctx["report_write_started"]:
            try:
                write_report(root_fd, output, report, ctx)
            except Exception as report_exc:
                report_error = type(report_exc).__name__ + ": " + str(report_exc)
        message = str(exc)
        failure = {
            "schema": "heptakernel.ordinary32-provider-restoration-failure.v1",
            "status": "FAIL_DATA_RESTORATION",
            "first_failure": {"stage": ctx["stage"], "type": type(exc).__name__[:64],
                              "message": message[:256],
                              "complete_message_identity": identity(message.encode("utf-8"))},
            "success_report_write_started": ctx["report_write_started"],
            "success_report_present": (output / "restore-report.json").exists(),
            "success_report_valid_for_handoff": False,
            "requires_successful_process_exit": True,
            "selected_written": ctx["selected_written"],
            "subject_calls": 0,
            "report_retention_error": report_error[:256] if report_error else None}
        marker = (json.dumps(failure, sort_keys=True, indent=2,
                             allow_nan=False) + "\n").encode("utf-8")
        try:
            need(len(marker) <= FAILURE_RESERVE, "bounded independent failure marker")
            write_copy(root_fd, "restore-failure.json", marker, ctx, failure_marker=True)
            saved, observed = read_regular(output / "restore-failure.json",
                                           FAILURE_RESERVE, ctx)
            need(saved == marker and observed["mode"] == COPY_MODE,
                 "complete independent failure-marker readback")
        except Exception as marker_exc:
            raise RecoveryError(
                str(exc) + "; independent failure marker could not complete: " +
                type(marker_exc).__name__ + ": " + str(marker_exc)) from exc
        raise
    finally:
        os.close(root_fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = restore(args.repo, args.output)
    except Exception as exc:
        print(json.dumps({"status": "FAIL_DATA_RESTORATION",
                          "error_type": type(exc).__name__,
                          "error": str(exc), "subject_calls": 0,
                          "restore_report_valid_for_handoff": False,
                          "requires_successful_process_exit": True},
                         sort_keys=True, allow_nan=False), file=sys.stderr)
        return 1
    print(json.dumps({"status": report["status"],
                      "restored_files": report["restored_files"],
                      "restored_bytes": report["restored_bytes"],
                      "report": "restore-report.json", "subject_calls": 0},
                     sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
