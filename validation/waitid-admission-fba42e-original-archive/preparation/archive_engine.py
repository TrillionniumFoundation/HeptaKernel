#!/usr/bin/env python3
"""Archive selected original files without modifying or executing them.

Public API:
    run(config, task) -> report
    verify_archive(archive_path, expected_index_bytes, expected_archive=None)

config["selections"] contains {name, path, recursive} dictionaries.  Names are
safe POSIX relative names; source paths are absolute.  expected_files optionally
maps absolute source paths to {bytes, sha256}.  lzma_dict_size_bytes defaults to
64 MiB and may be reduced for small local fixtures.

Each run creates a fresh archive-output-* directory beneath task.  A selected
supplemental input may be elsewhere beneath task, but no selected input may
overlap the new output directory.  Content objects in the tar are regular
files, never tar hardlinks.  index.json retains every original path separately.
No extraction, source rewriting, subprocess, project import or network is used.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import lzma
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile
import time
import traceback
import uuid

CHUNK = 1024 * 1024
VOLUME_BYTES = 8 * 1024 * 1024
DEFAULT_DICT_BYTES = 64 * 1024 * 1024
INDEX_SCHEMA = "original-evidence-content-archive-index.v1"
REPORT_SCHEMA = "original-evidence-content-archive-report.v1"
STAT_FIELDS = (
    "kind", "stat_mode", "mode", "uid", "gid", "size", "mtime_ns",
    "ctime_ns", "device", "inode", "nlink",
)
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
SHA1_RE = re.compile(r"[0-9a-f]{40}\Z")


class ArchiveError(RuntimeError):
    """An integrity, input, format or completeness check failed."""


class ArchiveFailure(ArchiveError):
    """A run failed; report and report_path identify retained evidence."""

    def __init__(self, message, report, report_path=None):
        super().__init__(message)
        self.report = report
        self.report_path = report_path


def _require(condition, message):
    if not condition:
        raise ArchiveError(message)


def _json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True)
            + "\n").encode("utf-8")


def _safe_name(value):
    _require(isinstance(value, str) and bool(value), "Empty/non-string archive name")
    _require(not value.startswith("/") and "\\" not in value,
             "Archive name must be a safe POSIX relative path: " + repr(value))
    _require(all(ord(c) >= 32 and ord(c) != 127 for c in value),
             "Control character in archive name: " + repr(value))
    pieces = value.split("/")
    _require(all(p and p not in (".", "..") for p in pieces),
             "Non-canonical archive name: " + repr(value))
    _require(str(PurePosixPath(value)) == value,
             "Non-canonical archive name: " + repr(value))
    return value


def _absolute_path(value):
    value = os.fspath(value)
    _require(isinstance(value, str) and value and "\0" not in value,
             "Source/output paths must be nonempty text paths")
    _require(os.path.isabs(value) and os.path.normpath(value) == value,
             "Expected a canonical absolute path: " + repr(value))
    return value


def _inside(path, parent):
    try:
        Path(path).relative_to(parent)
        return True
    except ValueError:
        return False


def _validate_output_location(output, source_paths):
    output = Path(output)
    resolved_output = output.resolve(strict=False)
    for source in source_paths:
        source = Path(source)
        for a, b in ((output, source),
                     (resolved_output, source.resolve(strict=False))):
            _require(not _inside(a, b) and not _inside(b, a),
                     "Output overlaps a selected original: " + str(source))


def _normalize_selections(raw):
    _require(isinstance(raw, list) and bool(raw), "selections must be a nonempty list")
    result = []
    for selection in raw:
        _require(isinstance(selection, dict), "Each selection must be an object")
        _require(set(selection) == {"name", "path", "recursive"},
                 "Each selection requires exactly name/path/recursive")
        _require(type(selection["recursive"]) is bool, "recursive must be bool")
        result.append({
            "name": _safe_name(selection["name"]),
            "path": _absolute_path(selection["path"]),
            "recursive": selection["recursive"],
        })
    result.sort(key=lambda row: row["name"])
    names = [row["name"] for row in result]
    for i, name in enumerate(names):
        for previous in names[:i]:
            _require(name != previous and not name.startswith(previous + "/")
                     and not previous.startswith(name + "/"),
                     "Overlapping archive selection names: "
                     + repr(previous) + " / " + repr(name))
    return result


def _stat_values(s):
    if stat.S_ISREG(s.st_mode):
        kind = "regular"
    elif stat.S_ISDIR(s.st_mode):
        kind = "directory"
    elif stat.S_ISLNK(s.st_mode):
        kind = "symlink"
    else:
        kind = "special"
    return {
        "kind": kind, "stat_mode": s.st_mode, "mode": stat.S_IMODE(s.st_mode),
        "uid": s.st_uid, "gid": s.st_gid, "size": s.st_size,
        "mtime_ns": s.st_mtime_ns, "ctime_ns": s.st_ctime_ns,
        "device": s.st_dev, "inode": s.st_ino, "nlink": s.st_nlink,
    }


def _metadata(path):
    before = _stat_values(os.lstat(path))
    _require(before["kind"] != "special", "Special file refused: " + str(path))
    if before["kind"] == "symlink":
        target = os.readlink(path)
        _require(_stat_values(os.lstat(path)) == before,
                 "Symlink changed while read: " + str(path))
        before["target"] = target
    return before


def _entry_metadata(entry):
    result = {key: entry[key] for key in STAT_FIELDS}
    if entry["kind"] == "symlink":
        result["target"] = entry["target"]
    return result


def _assert_original(entry):
    _require(_metadata(entry["original_path"]) == _entry_metadata(entry),
             "Original metadata changed: " + entry["original_path"])


def _open_flags(directory=False):
    _require(hasattr(os, "O_NOFOLLOW"), "O_NOFOLLOW is required")
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    if directory:
        flags |= os.O_DIRECTORY
    else:
        # Avoid blocking if a regular file is replaced with a FIFO before open.
        flags |= getattr(os, "O_NONBLOCK", 0)
    return flags


@contextlib.contextmanager
def _regular_file(entry):
    _require(entry["kind"] == "regular", "Expected a regular file")
    _assert_original(entry)
    fd = os.open(entry["original_path"], _open_flags())
    try:
        _require(_stat_values(os.fstat(fd)) == _entry_metadata(entry),
                 "Opened file differs from lstat snapshot: " + entry["original_path"])
        _assert_original(entry)
        with os.fdopen(fd, "rb", buffering=0, closefd=False) as stream:
            try:
                yield stream
            finally:
                _require(_stat_values(os.fstat(fd)) == _entry_metadata(entry),
                         "Opened file changed while read: " + entry["original_path"])
                _assert_original(entry)
    finally:
        os.close(fd)


def _directory_names(entry):
    _assert_original(entry)
    fd = os.open(entry["original_path"], _open_flags(directory=True))
    try:
        _require(_stat_values(os.fstat(fd)) == _entry_metadata(entry),
                 "Directory changed before enumeration: " + entry["original_path"])
        with os.scandir(fd) as iterator:
            names = sorted(item.name for item in iterator)
        _require(_stat_values(os.fstat(fd)) == _entry_metadata(entry),
                 "Directory changed during enumeration: " + entry["original_path"])
        _assert_original(entry)
        return names
    finally:
        os.close(fd)


def _enumerate(selections):
    rows, used = [], set()
    for selection in selections:
        pending = [(selection["name"], selection["path"])]
        while pending:
            name, path = pending.pop()
            _safe_name(name)
            _require(name not in used, "Duplicate enumerated archive name: " + name)
            used.add(name)
            entry = {"name": name, "original_path": path, **_metadata(path)}
            rows.append(entry)
            if entry["kind"] == "directory" and selection["recursive"]:
                children = _directory_names(entry)
                for child in reversed(children):
                    pending.append((name + "/" + child, os.path.join(path, child)))
    rows.sort(key=lambda row: row["name"])
    return rows


class _DigestReader:
    def __init__(self, stream, size, label):
        self.stream, self.size, self.label = stream, size, label
        self.count = 0
        self.sha256 = hashlib.sha256()
        self.git_sha1 = hashlib.sha1(("blob " + str(size) + "\0").encode("ascii"))

    def read(self, size):
        _require(isinstance(size, int) and size >= 0, "Unbounded reads are forbidden")
        data = self.stream.read(size)
        self.count += len(data)
        _require(self.count <= self.size, "File grew while read: " + self.label)
        self.sha256.update(data)
        self.git_sha1.update(data)
        return data

    def finish(self, expected=None):
        _require(self.read(1) == b"", "Unread bytes remain: " + self.label)
        _require(self.count == self.size, "Short file read: " + self.label)
        identity = {
            "bytes": self.count, "sha256": self.sha256.hexdigest(),
            "git_blob_sha1": self.git_sha1.hexdigest(),
        }
        if expected is not None:
            for key in ("bytes", "sha256", "git_blob_sha1"):
                if key in expected:
                    _require(identity[key] == expected[key],
                             "Content identity changed (" + key + "): " + self.label)
        return identity


def _hash_entry(entry):
    with _regular_file(entry) as stream:
        reader = _DigestReader(stream, entry["size"], entry["original_path"])
        while reader.read(CHUNK):
            pass
        return reader.finish()


def _file_entry(path):
    path = _absolute_path(path)
    return {"name": Path(path).name, "original_path": path, **_metadata(path)}


def _file_identity(path):
    return {"path": str(path), **_hash_entry(_file_entry(path))}


def _bytes_identity(data):
    return {
        "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
        "git_blob_sha1": hashlib.sha1(
            ("blob " + str(len(data)) + "\0").encode("ascii") + data).hexdigest(),
    }


def _write_bytes_new(path, data):
    with Path(path).open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _write_json_new(path, value):
    _write_bytes_new(path, _json_bytes(value))


def _object_name(sha256, size):
    return "objects/" + sha256 + "-" + str(size)


def _tar_info(name, size):
    info = tarfile.TarInfo(name)
    info.type, info.size, info.mode = tarfile.REGTYPE, size, 0o600
    info.uid = info.gid = info.mtime = 0
    info.uname = info.gname = info.linkname = ""
    return info


def _write_archive(path, index, index_bytes, dict_size, progress):
    entries = {row["name"]: row for row in index["entries"]}
    with Path(path).open("xb") as raw:
        with lzma.LZMAFile(
            raw, "w", format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64,
            filters=[{"id": lzma.FILTER_LZMA2, "preset": 6, "dict_size": dict_size}],
        ) as compressed:
            with tarfile.open(fileobj=compressed, mode="w|",
                              format=tarfile.USTAR_FORMAT) as archive:
                archive.addfile(_tar_info("index.json", len(index_bytes)),
                                io.BytesIO(index_bytes))
                for number, obj in enumerate(index["objects"], 1):
                    entry = entries[obj["representative"]]
                    with _regular_file(entry) as stream:
                        reader = _DigestReader(stream, entry["size"], entry["original_path"])
                        archive.addfile(_tar_info(obj["member"], obj["bytes"]), reader)
                        reader.finish(obj)
                    if number % 250 == 0:
                        progress("archive-objects", completed=number,
                                 total=len(index["objects"]))
        raw.flush()
        os.fsync(raw.fileno())


class _StrictXZReader(io.RawIOBase):
    """Read exactly one complete XZ stream, including its footer and no suffix."""

    def __init__(self, raw):
        super().__init__()
        self.raw = raw
        self.decoder = lzma.LZMADecompressor(
            format=lzma.FORMAT_XZ, memlimit=512 * 1024 * 1024)
        self.pending = b""
        self.finished = False

    def readable(self):
        return True

    def readinto(self, target):
        if not target:
            return 0
        while not self.pending and not self.finished:
            needs_input = self.decoder.needs_input
            data = self.raw.read(CHUNK) if needs_input else b""
            _require(not needs_input or bool(data), "Truncated XZ stream/footer")
            try:
                self.pending = self.decoder.decompress(data, max_length=CHUNK)
            except lzma.LZMAError as error:
                raise ArchiveError("Invalid XZ stream: " + str(error)) from error
            if self.decoder.eof:
                _require(not self.decoder.unused_data and self.raw.read(1) == b"",
                         "Trailing bytes or a second XZ stream are forbidden")
                self.finished = True
        amount = min(len(target), len(self.pending))
        target[:amount] = self.pending[:amount]
        self.pending = self.pending[amount:]
        return amount


def _validate_index(index):
    _require(index.get("schema") == INDEX_SCHEMA, "Unknown archive index schema")
    entries = index.get("entries")
    objects = index.get("objects")
    _require(isinstance(entries, list) and isinstance(objects, list),
             "Incomplete archive index")
    by_name, by_object, references = {}, {}, {}
    for entry in entries:
        name = _safe_name(entry["name"])
        _require(name not in by_name, "Duplicate original path in index: " + name)
        _absolute_path(entry["original_path"])
        _require(entry["kind"] in ("regular", "directory", "symlink"),
                 "Invalid source kind in index")
        for field in STAT_FIELDS:
            _require(field in entry, "Missing original metadata field: " + field)
        if entry["kind"] == "symlink":
            _require(isinstance(entry.get("target"), str), "Missing symlink text")
        if entry["kind"] == "regular":
            _require(SHA256_RE.fullmatch(entry["sha256"]) is not None
                     and SHA1_RE.fullmatch(entry["git_blob_sha1"]) is not None,
                     "Invalid original file digests")
            expected_member = _object_name(entry["sha256"], entry["size"])
            _require(entry["object_member"] == expected_member,
                     "Original-to-object mapping changed")
            references.setdefault(expected_member, []).append(name)
        by_name[name] = entry
    for obj in objects:
        member = obj["member"]
        _require(member == _object_name(obj["sha256"], obj["bytes"])
                 and member not in by_object, "Invalid/duplicate object name")
        _require(SHA256_RE.fullmatch(obj["sha256"]) is not None
                 and SHA1_RE.fullmatch(obj["git_blob_sha1"]) is not None,
                 "Invalid object digests")
        names = references.get(member, [])
        _require(names and len(names) == obj["reference_count"],
                 "Object reference count mismatch")
        _require(obj["representative"] in names, "Invalid representative source")
        for name in names:
            entry = by_name[name]
            _require((entry["size"], entry["sha256"], entry["git_blob_sha1"])
                     == (obj["bytes"], obj["sha256"], obj["git_blob_sha1"]),
                     "Content deduplication lost an original identity")
        by_object[member] = obj
    _require(set(references) == set(by_object), "Missing/unreferenced content object")
    _require(index["entry_count"] == len(entries), "Original entry count mismatch")
    return by_name, by_object


def verify_archive(archive_path, expected_index_bytes, expected_archive=None):
    """Independently reopen and exhaust the XZ/tar; compare originals bytewise.

    Each stored object is compared with its representative original file.  run()
    subsequently hashes every original path, including all duplicate-content paths.
    The index member must equal the supplied complete original index bytes exactly.
    """
    started = time.monotonic()
    _require(isinstance(expected_index_bytes, bytes), "Expected raw index bytes")
    index = json.loads(expected_index_bytes)
    entries, objects = _validate_index(index)
    archive_entry = _file_entry(archive_path)
    _require(archive_entry["kind"] == "regular", "Archive must be a regular file")
    if expected_archive is not None:
        _require(archive_entry["size"] == expected_archive["bytes"],
                 "Compressed archive byte length changed")
    order = ["index.json"] + [obj["member"] for obj in index["objects"]]
    seen, compared_bytes, padding = [], 0, 0
    with _regular_file(archive_entry) as raw:
        raw_digest = _DigestReader(raw, archive_entry["size"], str(archive_path))
        xz = _StrictXZReader(raw_digest)
        decoded = io.BufferedReader(xz, buffer_size=CHUNK)
        try:
            with tarfile.open(fileobj=decoded, mode="r|", bufsize=CHUNK) as archive:
                for member in archive:
                    _require(len(seen) < len(order) and member.name == order[len(seen)],
                             "Missing, duplicate, extra or reordered tar member: "
                             + member.name)
                    _require(member.type == tarfile.REGTYPE and not member.linkname
                             and not member.pax_headers, "Non-regular tar member refused")
                    _require(member.mode == 0o600 and member.uid == member.gid == 0
                             and member.mtime == 0 and not member.uname and not member.gname,
                             "Content-object tar metadata changed")
                    seen.append(member.name)
                    source = archive.extractfile(member)
                    _require(source is not None, "Tar member could not be opened")
                    if member.name == "index.json":
                        _require(member.size == len(expected_index_bytes),
                                 "Index member byte length changed")
                        offset = 0
                        while offset < member.size:
                            data = source.read(min(CHUNK, member.size - offset))
                            _require(data and data == expected_index_bytes[offset:offset + len(data)],
                                     "Archive index bytes changed")
                            offset += len(data)
                        _require(source.read(1) == b"", "Extra index member bytes")
                    else:
                        obj = objects[member.name]
                        entry = entries[obj["representative"]]
                        _require(member.size == obj["bytes"], "Object byte length changed")
                        with _regular_file(entry) as original:
                            original_digest = _DigestReader(
                                original, entry["size"], entry["original_path"])
                            stored_digest = _DigestReader(source, obj["bytes"], member.name)
                            while True:
                                data = stored_digest.read(CHUNK)
                                if not data:
                                    break
                                _require(original_digest.read(len(data)) == data,
                                         "Archived object differs byte-for-byte from original: "
                                         + entry["original_path"])
                                compared_bytes += len(data)
                            stored_digest.finish(obj)
                            original_digest.finish(obj)
                _require(seen == order, "Archive is missing expected members")
                # Drain through tarfile's stream buffer, not merely its underlying
                # file.  This checks the second EOF block, padding and XZ footer.
                while True:
                    data = archive.fileobj.read(CHUNK)
                    if not data:
                        break
                    _require(not any(data), "Nonzero bytes after tar end marker")
                    padding += len(data)
                _require(padding >= 512, "Missing second tar end marker")
            _require(xz.finished, "XZ stream/footer was not completely consumed")
            raw_identity = raw_digest.finish(expected_archive)
        finally:
            decoded.close()
    return {
        "status": "PASS", "tar_members": len(seen), "stored_objects": len(objects),
        "representative_files_compared_byte_for_byte": len(objects),
        "object_bytes_compared": compared_bytes, "raw_index_bytes_equal": True,
        "complete_xz_footer_verified": True, "trailing_bytes_rejected": True,
        "tar_zero_padding_bytes_after_first_end_marker": padding,
        "archive_identity": {"path": str(archive_path), **raw_identity},
        "duration_seconds": time.monotonic() - started,
    }


def _check_expected_files(expected, entries):
    _require(isinstance(expected, dict), "expected_files must be an object")
    by_path = {}
    for entry in entries:
        by_path.setdefault(entry["original_path"], []).append(entry)
    checked = []
    for path, identity in sorted(expected.items()):
        _absolute_path(path)
        _require(isinstance(identity, dict) and set(identity) == {"bytes", "sha256"},
                 "Each expected file requires exactly bytes/sha256")
        _require(type(identity["bytes"]) is int and identity["bytes"] >= 0
                 and isinstance(identity["sha256"], str)
                 and SHA256_RE.fullmatch(identity["sha256"]) is not None,
                 "Invalid expected-file identity")
        _require(path in by_path, "Expected file was not selected: " + path)
        for row in by_path[path]:
            _require(row["kind"] == "regular" and row["size"] == identity["bytes"]
                     and row["sha256"] == identity["sha256"],
                     "Expected original file identity failed: " + path)
        checked.append({"path": path, **identity})
    return checked


def _same_enumeration(expected, actual):
    def stripped(row):
        return {"name": row["name"], "original_path": row["original_path"],
                **_entry_metadata(row)}
    _require([stripped(row) for row in expected] == [stripped(row) for row in actual],
             "Original paths, types or metadata changed between complete enumerations")


def _split_and_verify(archive_path, archive_identity, output):
    parts_dir = output / "parts"
    parts_dir.mkdir(mode=0o700)
    rows = []
    archive_entry = _file_entry(archive_path)
    with _regular_file(archive_entry) as source:
        reader = _DigestReader(source, archive_entry["size"], str(archive_path))
        offset = 0
        while offset < archive_identity["bytes"]:
            amount = min(VOLUME_BYTES, archive_identity["bytes"] - offset)
            data = reader.read(amount)
            _require(len(data) == amount, "Short compressed-archive split read")
            name = "originals.tar.xz.part" + str(len(rows) + 1).zfill(6)
            path = parts_dir / name
            _write_bytes_new(path, data)
            rows.append({"name": "parts/" + name, "path": str(path), "offset": offset,
                         **_bytes_identity(data)})
            offset += len(data)
        reader.finish(archive_identity)
    # Reopen every part independently and compare raw bytes with the full archive.
    concatenated_sha = hashlib.sha256()
    concatenated_git = hashlib.sha1(
        ("blob " + str(archive_identity["bytes"]) + "\0").encode("ascii"))
    compared = 0
    with _regular_file(archive_entry) as original:
        original_digest = _DigestReader(
            original, archive_entry["size"], str(archive_path))
        for part in rows:
            _require(part["offset"] == compared, "Noncontiguous part offsets")
            part_entry = _file_entry(part["path"])
            with _regular_file(part_entry) as source:
                part_digest = _DigestReader(source, part["bytes"], part["path"])
                while True:
                    data = part_digest.read(CHUNK)
                    if not data:
                        break
                    _require(original_digest.read(len(data)) == data,
                             "Split volume differs from original archive bytes")
                    concatenated_sha.update(data)
                    concatenated_git.update(data)
                    compared += len(data)
                part_digest.finish(part)
        original_digest.finish(archive_identity)
    _require(compared == archive_identity["bytes"]
             and concatenated_sha.hexdigest() == archive_identity["sha256"]
             and concatenated_git.hexdigest() == archive_identity["git_blob_sha1"],
             "Split volumes do not reconstruct the original compressed bytes")
    result = {
        "schema": "original-evidence-archive-raw-volumes.v1", "status": "PASS",
        "archive": archive_identity, "volume_bytes": VOLUME_BYTES,
        "raw_bytes_not_reencoded": True, "parts": rows,
        "part_count": len(rows), "total_bytes": compared,
        "every_part_independently_reopened_and_compared": True,
        "concatenated_sha256": concatenated_sha.hexdigest(),
        "concatenated_git_blob_sha1": concatenated_git.hexdigest(),
    }
    _write_json_new(output / "volumes-index.json", result)
    return result


def run(config, task):
    """Create and fully verify one new archive; retain failed outputs and raise."""
    started = time.monotonic()
    report = {
        "schema": REPORT_SCHEMA, "status": "FAILED", "phase": "preflight",
        "started_unix_ns": time.time_ns(), "original_access_times_excluded": True,
        "content_deduplication_is_storage_only": True,
    }
    output, progress_stream, report_path = None, None, None

    def progress(phase, **values):
        report["phase"] = phase
        if progress_stream is not None:
            progress_stream.write(json.dumps({
                "phase": phase, "elapsed_seconds": time.monotonic() - started,
                **values}, sort_keys=True) + "\n")
            progress_stream.flush()

    try:
        _require(isinstance(config, dict), "config must be an object")
        # Freeze the caller's JSON configuration without importing project code.
        config = json.loads(json.dumps(config, ensure_ascii=True))
        raw_selections = config.get("selections")
        _require(isinstance(raw_selections, list) and bool(raw_selections),
                 "selections must be a nonempty list")
        source_paths = [_absolute_path(row["path"]) for row in raw_selections]
        task = Path(_absolute_path(task))
        output = task / ("archive-output-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
                         + "-" + uuid.uuid4().hex[:12])
        _validate_output_location(output, source_paths)
        task.mkdir(parents=True, exist_ok=True)
        _require(stat.S_ISDIR(os.lstat(task).st_mode) and not task.is_symlink(),
                 "task must be a real directory")
        _validate_output_location(output, source_paths)
        output.mkdir(mode=0o700)
        report["output_directory"] = str(output)
        report_path = output / "report.json"
        progress_stream = (output / "progress.jsonl").open("x", encoding="utf-8")
        selections = _normalize_selections(raw_selections)
        dict_size = config.get("lzma_dict_size_bytes", DEFAULT_DICT_BYTES)
        _require(type(dict_size) is int and 1024 * 1024 <= dict_size <= DEFAULT_DICT_BYTES
                 and dict_size & (dict_size - 1) == 0,
                 "lzma_dict_size_bytes must be a power of two from 1 through 64 MiB")
        report["lzma_dict_size_bytes"] = dict_size
        progress("enumerating-originals")
        entries = _enumerate(selections)
        progress("hashing-all-originals", entries=len(entries))
        objects = {}
        regular_count = 0
        for entry in entries:
            if entry["kind"] != "regular":
                continue
            identity = _hash_entry(entry)
            entry.update(sha256=identity["sha256"],
                         git_blob_sha1=identity["git_blob_sha1"])
            member = _object_name(identity["sha256"], identity["bytes"])
            entry["object_member"] = member
            if member not in objects:
                objects[member] = {
                    "member": member, **identity,
                    "representative": entry["name"], "reference_count": 0,
                }
            obj = objects[member]
            _require(obj["git_blob_sha1"] == identity["git_blob_sha1"],
                     "SHA256/size collision disagrees with Git blob SHA1")
            obj["reference_count"] += 1
            regular_count += 1
            if regular_count % 500 == 0:
                progress("hashing-all-originals", completed=regular_count)
        anchors = _check_expected_files(config.get("expected_files", {}), entries)
        _same_enumeration(entries, _enumerate(selections))
        index = {
            "schema": INDEX_SCHEMA, "created_unix_ns": time.time_ns(),
            "selections": selections, "expected_files_checked": anchors,
            "entry_count": len(entries), "regular_file_count": regular_count,
            "directory_count": sum(row["kind"] == "directory" for row in entries),
            "symlink_count": sum(row["kind"] == "symlink" for row in entries),
            "unique_original_path_count": len({row["original_path"] for row in entries}),
            "logical_file_bytes": sum(row["size"] for row in entries
                                      if row["kind"] == "regular"),
            "stored_object_count": len(objects),
            "stored_object_bytes": sum(row["bytes"] for row in objects.values()),
            "entries": entries, "objects": [objects[key] for key in sorted(objects)],
            "access_times_excluded": True,
            "all_original_paths_have_independent_entries": True,
            "duplicate_content_does_not_imply_original_hardlinks": True,
            "regular_files_must_not_be_restored_as_content_based_hardlinks": True,
        }
        _validate_index(index)
        index_bytes = _json_bytes(index)
        index_path, archive_path = output / "index.json", output / "originals.tar.xz"
        _write_bytes_new(index_path, index_bytes)
        report.update(index_path=str(index_path), archive_path=str(archive_path),
                      index_identity=_bytes_identity(index_bytes),
                      counts={key: index[key] for key in (
                          "entry_count", "regular_file_count", "directory_count",
                          "symlink_count", "unique_original_path_count",
                          "logical_file_bytes", "stored_object_count", "stored_object_bytes")},
                      expected_files_checked=anchors)
        progress("writing-complete-content-archive")
        _write_archive(archive_path, index, index_bytes, dict_size, progress)
        archive_identity = _file_identity(archive_path)
        report["archive_identity"] = archive_identity
        progress("independent-archive-reopen")
        roundtrip = verify_archive(archive_path, index_bytes, archive_identity)
        report["archive_roundtrip"] = roundtrip
        progress("splitting-and-reopening-raw-volumes")
        volumes = _split_and_verify(archive_path, archive_identity, output)
        report.update(volumes_index_path=str(output / "volumes-index.json"),
                      volume_count=volumes["part_count"], volume_bytes=VOLUME_BYTES)
        progress("final-original-enumeration-and-full-hashes")
        current = _enumerate(selections)
        _same_enumeration(entries, current)
        originals = {row["name"]: row for row in entries}
        verified = 0
        for row in current:
            if row["kind"] == "regular":
                identity = _hash_entry(row)
                old = originals[row["name"]]
                _require(identity == {
                    "bytes": old["size"], "sha256": old["sha256"],
                    "git_blob_sha1": old["git_blob_sha1"]},
                    "Original content changed before final verification: "
                    + row["original_path"])
                verified += 1
                if verified % 500 == 0:
                    progress("final-original-enumeration-and-full-hashes",
                             completed=verified)
        _same_enumeration(entries, _enumerate(selections))
        _require(_file_identity(index_path) == {"path": str(index_path),
                                               **_bytes_identity(index_bytes)},
                 "External index changed after archive verification")
        progress("complete")
        report.update(
            status="PASS", phase="complete",
            final_regular_files_fully_rehashed=verified,
            final_original_paths_types_metadata_and_bytes_unchanged=True,
            every_archive_member_reopened_and_verified=True,
            every_raw_volume_reopened_and_verified=True,
            duration_seconds=time.monotonic() - started,
            completed_unix_ns=time.time_ns(),
            roundtrip_report_path=str(output / "roundtrip-report.json"),
            report_path=str(report_path),
        )
        _write_json_new(output / "roundtrip-report.json", {
            "schema": "original-evidence-full-roundtrip.v1", "status": "PASS",
            "archive": roundtrip, "volume_index": str(output / "volumes-index.json"),
            "raw_volume_count": volumes["part_count"],
            "raw_volume_bytes_equal_to_archive": True,
            "final_entries_reenumerated": len(entries),
            "final_regular_files_fully_rehashed": verified,
            "final_paths_types_metadata_and_bytes_unchanged": True,
            "access_times_excluded": True,
        })
        _write_json_new(report_path, report)
        return report
    except BaseException as error:
        report.update(status="FAILED", error_type=type(error).__name__,
                      error=str(error), traceback=traceback.format_exc(),
                      duration_seconds=time.monotonic() - started,
                      completed_unix_ns=time.time_ns())
        if output is not None and output.is_dir():
            try:
                failed_roundtrip = output / "roundtrip-report.json"
                if not failed_roundtrip.exists():
                    _write_json_new(failed_roundtrip, {
                        "schema": "original-evidence-full-roundtrip.v1",
                        "status": "FAILED", "phase": report["phase"],
                        "error_type": type(error).__name__, "error": str(error),
                        "completed_checks": report.get("archive_roundtrip"),
                    })
                if report_path is None or report_path.exists():
                    report_path = output / ("failure-report-" + uuid.uuid4().hex + ".json")
                report["report_path"] = str(report_path)
                _write_json_new(report_path, report)
            except BaseException as report_error:
                report["failure_report_write_error"] = repr(report_error)
        raise ArchiveFailure("Archive failed in " + report["phase"] + ": " + str(error),
                             report, str(report_path) if report_path else None) from error
    finally:
        if progress_stream is not None:
            progress_stream.close()


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--task", type=Path, required=True)
    args = parser.parse_args()
    result = run(json.loads(args.config.read_bytes()), args.task)
    print(json.dumps({key: result[key] for key in (
        "status", "output_directory", "report_path", "archive_identity", "counts")},
        sort_keys=True))
