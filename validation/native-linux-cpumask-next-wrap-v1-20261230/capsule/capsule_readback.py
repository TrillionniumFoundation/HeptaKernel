#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent file-only cpumask capsule readback and fresh-root recovery.

This program never imports project code or invokes a compiler, decoder, loader,
native entry, Make target or guest. A successful receipt describes retained
bytes only; it does not repeat or replace the original qualification.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import traceback
import zlib

PART_LIMIT = 8_388_480
READ_CHUNK = 64 * 1024
MAX_JSON = 64 * 1024 * 1024
MAX_COMPRESSED = 16 * 1024 * 1024 * 1024
MAX_TAR = 64 * 1024 * 1024 * 1024
MAX_MEMBERS = 200_000
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
GIT_RE = re.compile(r"[0-9a-f]{40}\Z")
SCHEMA = "heptakernel.cpumask-next-wrap-capsule-readback.v1"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def integer(value, minimum, maximum, name):
    require(type(value) is int and minimum <= value <= maximum,
            "Invalid integer: " + name)
    return value


def fields(value, expected, name):
    require(type(value) is dict and set(value) == set(expected),
            "Unexpected object fields: " + name)
    return value


def digest(value, name, *, git=False):
    require(type(value) is str and (GIT_RE if git else SHA256_RE).fullmatch(value),
            "Invalid digest: " + name)
    return value


def strict(raw):
    require(type(raw) is bytes and len(raw) <= MAX_JSON, "JSON byte limit exceeded")
    def pairs(items):
        result = {}
        for name, value in items:
            require(name not in result, "Duplicate JSON key: " + name)
            result[name] = value
        return result
    def number(token):
        require(len(token) <= 32, "JSON integer token is too long")
        value = int(token)
        require(str(value) == token, "Noncanonical JSON integer")
        return value
    def invalid(token):
        raise ValueError("Noninteger JSON number: " + token)
    return json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=pairs,
                      parse_int=number, parse_float=invalid, parse_constant=invalid)


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True,
                       allow_nan=False) + "\n").encode("ascii")


def safe_path(value):
    require(type(value) is str and value and "\\" not in value
            and "\x00" not in value, "Invalid member path")
    value.encode("utf-8", "strict")
    path = PurePosixPath(value)
    require(not path.is_absolute() and path.as_posix() == value
            and all(part not in ("", ".", "..") for part in value.split("/")),
            "Noncanonical member path: " + repr(value))
    require(all(ord(character) >= 32 and ord(character) != 127 for character in value),
            "Control character in member path")
    return value


def flat_name(value):
    safe_path(value)
    require("/" not in value, "Capsule input must be a direct child file")
    return value


def stat_identity(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_size,
            value.st_mtime_ns, value.st_ctime_ns, value.st_nlink)


def git_hasher(size):
    value = hashlib.sha1(usedforsecurity=False)
    value.update(("blob " + str(size) + "\0").encode("ascii"))
    return value


class StableInput:
    """An exact no-follow file descriptor, hashed only as its bytes are consumed."""
    def __init__(self, directory_fd, name, expected_size=None):
        self.directory_fd = directory_fd
        self.name = flat_name(name)
        preliminary = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        require(stat.S_ISREG(preliminary.st_mode), "Input is not a regular file")
        self.fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                          dir_fd=directory_fd)
        try:
            self.before = os.fstat(self.fd)
            require(stat.S_ISREG(self.before.st_mode)
                    and stat_identity(self.before) == stat_identity(preliminary),
                    "Input changed while opening its regular descriptor")
            if expected_size is not None:
                require(self.before.st_size == expected_size, "Input size differs: " + name)
            self.size = self.before.st_size
            self.offset = 0
            self.sha = hashlib.sha256()
            self.git = git_hasher(self.size)
            self.finished = False
        except BaseException:
            os.close(self.fd)
            raise

    def read(self, count):
        integer(count, 0, READ_CHUNK, "input read count")
        raw = os.read(self.fd, count)
        require(raw or count == 0 or self.offset == self.size, "Input ended before its recorded size")
        self.offset += len(raw)
        require(self.offset <= self.size, "Input grew during read: " + self.name)
        self.sha.update(raw)
        self.git.update(raw)
        return raw

    def finish(self):
        require(not self.finished and self.offset == self.size, "Incomplete input: " + self.name)
        require(os.read(self.fd, 1) == b"", "Extra input bytes: " + self.name)
        require(stat_identity(os.fstat(self.fd)) == stat_identity(self.before),
                "Input descriptor changed: " + self.name)
        current = os.stat(self.name, dir_fd=self.directory_fd, follow_symlinks=False)
        require(stat_identity(current) == stat_identity(self.before), "Input path changed: " + self.name)
        self.finished = True
        return dict(path=self.name, bytes=self.size, mode=stat.S_IMODE(self.before.st_mode),
                    sha256=self.sha.hexdigest(), git_blob=self.git.hexdigest())

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def read_small(directory_fd, name, expected_size=None):
    source = StableInput(directory_fd, name, expected_size)
    try:
        require(source.size <= MAX_JSON, "Metadata file exceeds its bound")
        pieces = []
        while source.offset < source.size:
            pieces.append(source.read(min(READ_CHUNK, source.size-source.offset)))
        return b"".join(pieces), source.finish(), stat_identity(source.before)
    finally:
        source.close()


class Parts:
    def __init__(self, directory_fd, rows, expected_bytes):
        self.directory_fd = directory_fd
        self.rows = rows
        self.expected_bytes = expected_bytes
        self.index = 0
        self.current = None
        self.offset = 0
        self.sha = hashlib.sha256()
        self.git = git_hasher(expected_bytes)
        self.receipts = []
        self.states = []
        self.finished = False

    def read(self, count):
        integer(count, 1, READ_CHUNK, "part read count")
        while self.index < len(self.rows):
            row = self.rows[self.index]
            if self.current is None:
                self.current = StableInput(self.directory_fd, row["path"], row["bytes"])
            remaining = self.current.size - self.current.offset
            if remaining:
                raw = self.current.read(min(count, remaining))
                require(raw, "Truncated part: " + row["path"])
                self.offset += len(raw)
                require(self.offset <= self.expected_bytes, "Concatenated parts grew")
                self.sha.update(raw)
                self.git.update(raw)
                return raw
            actual = self.current.finish()
            require(actual == {name: row[name] for name in
                    ("path", "bytes", "mode", "sha256", "git_blob")}, "Part identity differs")
            self.states.append((row["path"], stat_identity(self.current.before)))
            self.receipts.append(actual)
            self.current.close()
            self.current = None
            self.index += 1
        require(self.offset == self.expected_bytes, "Incomplete concatenated gzip")
        self.finished = True
        return b""

    def finish(self):
        require(self.read(1) == b"", "Unconsumed gzip bytes")
        return dict(bytes=self.offset, sha256=self.sha.hexdigest(), git_blob=self.git.hexdigest())

    def check_paths(self):
        require(self.finished, "Part stream did not finish")
        for name, before in self.states:
            after = os.stat(name, dir_fd=self.directory_fd, follow_symlinks=False)
            require(stat_identity(after) == before, "Part changed after read: " + name)

    def close(self):
        if self.current is not None:
            self.current.close()
            self.current = None


class GzipTar:
    """One gzip member, bounded incrementally by the committed tar byte count."""
    def __init__(self, compressed, expected_bytes):
        self.compressed = compressed
        self.expected_bytes = expected_bytes
        self.decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        self.pending = b""
        self.position = 0
        self.sha = hashlib.sha256()
        self.finished = False

    def read(self, count):
        integer(count, 1, READ_CHUNK, "gzip read count")
        if self.finished:
            return b""
        pieces = []
        produced = 0
        while produced < count and not self.finished:
            limit = min(count-produced, self.expected_bytes-self.position+1)
            require(limit > 0, "Expanded tar exceeds its committed bound")
            incoming = self.pending
            self.pending = b""
            raw = self.decoder.decompress(incoming, limit)
            self.pending = self.decoder.unconsumed_tail
            if not raw and not incoming and not self.decoder.eof:
                incoming = self.compressed.read(READ_CHUNK)
                require(incoming, "Truncated gzip stream")
                raw = self.decoder.decompress(incoming, limit)
                self.pending = self.decoder.unconsumed_tail
            if raw:
                self.position += len(raw)
                require(self.position <= self.expected_bytes, "Expanded tar exceeds its committed bound")
                self.sha.update(raw)
                pieces.append(raw)
                produced += len(raw)
            if self.decoder.eof:
                require(not self.decoder.unused_data and not self.pending,
                        "Trailing or concatenated gzip member")
                require(self.compressed.read(1) == b"", "Trailing compressed bytes")
                self.finished = True
            elif incoming and not raw:
                require(len(self.pending) < len(incoming), "Gzip decompression made no progress")
        return b"".join(pieces)

    def finish(self):
        require(self.finished and self.position == self.expected_bytes,
                "Incomplete expanded tar")
        return dict(bytes=self.position, sha256=self.sha.hexdigest())


def read_exact(stream, size):
    integer(size, 0, MAX_TAR, "exact read size")
    pieces = []
    remaining = size
    while remaining:
        raw = stream.read(min(remaining, READ_CHUNK))
        require(raw, "Truncated tar record")
        pieces.append(raw)
        remaining -= len(raw)
    return b"".join(pieces)


def octal(raw, name):
    stripped = raw.strip(b"\0 ")
    require(not stripped or re.fullmatch(b"[0-7]+", stripped), "Non-octal USTAR field: " + name)
    return 0 if not stripped else int(stripped, 8)


def ustar_text(raw, name):
    content, separator, padding = raw.partition(b"\0")
    require(not separator or not padding.strip(b"\0"), "Nonzero USTAR text padding: " + name)
    return content.decode("utf-8", "strict")


def parse_header(raw, row):
    require(len(raw) == 512 and any(raw), "Missing USTAR member header")
    expected_checksum = octal(raw[148:156], "checksum")
    require(sum(raw[:148]) + 8*32 + sum(raw[156:]) == expected_checksum,
            "USTAR header checksum differs")
    require(raw[257:265] == b"ustar\x0000", "Only the fixed USTAR format is accepted")
    require(raw[500:] == bytes(12), "Nonzero USTAR reserved bytes")
    prefix = ustar_text(raw[345:500], "prefix")
    name = ustar_text(raw[:100], "name")
    path = prefix + "/" + name if prefix else name
    if row["kind"] == "directory" and path.endswith("/"):
        path = path[:-1]
    require(safe_path(path) == row["path"], "USTAR member order/path differs")
    wanted_type = b"0" if row["kind"] == "file" else b"5"
    require(raw[156:157] == wanted_type, "Link, extended, sparse or unexpected tar entry")
    require(ustar_text(raw[157:257], "linkname") == "", "USTAR link target is forbidden")
    require(ustar_text(raw[265:297], "uname") == ""
            and ustar_text(raw[297:329], "gname") == "", "USTAR named ownership differs")
    for start, end, label in ((108,116,"uid"), (116,124,"gid"), (136,148,"mtime"),
                              (329,337,"devmajor"), (337,345,"devminor")):
        require(octal(raw[start:end], label) == 0, "USTAR normalized metadata differs: " + label)
    require(octal(raw[100:108], "mode") == row["mode"], "USTAR mode differs")
    require(octal(raw[124:136], "size") == row["bytes"], "USTAR size differs")
    return path


def read_tar(stream, members, restore, capture_paths):
    files = directories = source_bytes = 0
    offsets = []
    captured = {}
    for row in members:
        offset = stream.position
        parse_header(read_exact(stream, 512), row)
        offsets.append(dict(path=row["path"], header_offset=offset,
                            data_offset=offset+512, bytes=row["bytes"]))
        if row["kind"] == "directory":
            directories += 1
            if restore is not None:
                restore.directory(row)
            continue
        files += 1
        source_bytes += row["bytes"]
        hasher = hashlib.sha256()
        git = git_hasher(row["bytes"])
        kept = [] if row["path"] in capture_paths else None
        output = None if restore is None else restore.file(row)
        try:
            remaining = row["bytes"]
            while remaining:
                raw = read_exact(stream, min(READ_CHUNK, remaining))
                hasher.update(raw)
                git.update(raw)
                if kept is not None:
                    kept.append(raw)
                if output is not None:
                    restore.write(output, raw)
                remaining -= len(raw)
            require(hasher.hexdigest() == row["sha256"]
                    and git.hexdigest() == row["git_blob"], "Complete member byte identity differs: " + row["path"])
            if kept is not None:
                captured[row["path"]] = b"".join(kept)
            if output is not None:
                restore.finish_file(output, row)
                output = None
        finally:
            if output is not None:
                restore.abort_file(output)
        padding = (-row["bytes"]) % 512
        require(read_exact(stream, padding) == bytes(padding), "Nonzero USTAR member padding")
    require(read_exact(stream, 1024) == bytes(1024), "Missing USTAR end markers")
    while True:
        tail = stream.read(READ_CHUNK)
        if not tail:
            break
        require(not any(tail), "Nonzero data after USTAR end markers")
    require(stream.position % 512 == 0, "Partial final USTAR block")
    require(set(captured) == capture_paths, "Incomplete retained report/source capture")
    return dict(files=files, directories=directories, source_bytes=source_bytes), offsets, captured


RESERVED = {"RESTORE_CLAIM.json", "RESTORE_COMPLETE.json", "RESTORE_FAILED.json"}


def parent_directory(path):
    path = Path(path)
    require(path.is_absolute() and path.name not in ("", ".", ".."),
            "An absolute file/root destination is required")
    require(path.parent.resolve(strict=True) == path.parent,
            "Destination parent must be canonical and must already exist")
    fd = os.open(str(path.parent), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    return path, fd


def write_all(fd, raw):
    offset = 0
    while offset < len(raw):
        written = os.write(fd, raw[offset:])
        require(written > 0, "Output write made no progress")
        offset += written


def publish_json(directory_fd, name, value):
    """An absent-name hard link publishes one complete regular JSON file."""
    flat_name(name)
    temporary = ".cpumask-json-" + os.urandom(16).hex()
    fd = os.open(temporary, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=directory_fd)
    try:
        raw = canonical(value)
        write_all(fd, raw)
        os.fsync(fd)
        require(os.pread(fd, len(raw)+1, 0) == raw, "Written receipt bytes differ")
        os.link(temporary, name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd,
                follow_symlinks=False)
        os.unlink(temporary, dir_fd=directory_fd)
        os.fsync(directory_fd)
        return dict(path=name, bytes=len(raw), mode=0o600,
                    sha256=hashlib.sha256(raw).hexdigest(),
                    git_blob=hashlib.sha1(("blob " + str(len(raw)) + "\0").encode("ascii") + raw,
                                         usedforsecurity=False).hexdigest())
    finally:
        # An unpublished temporary is retained if writing/publication fails.
        os.close(fd)


class Restore:
    """Atomic fresh-root claim, exclusive members, final completion-marker commit."""
    def __init__(self, destination, manifest_sha256):
        self.path, parent = parent_directory(destination)
        self.root_fd = None
        self.open_files = {}
        self.directories = {}
        self.states = {}
        self.complete = False
        try:
            os.mkdir(self.path.name, 0o700, dir_fd=parent)
            self.root_fd = os.open(self.path.name, os.O_RDONLY | os.O_DIRECTORY |
                                   os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            os.fchmod(self.root_fd, 0o700)
            self.root_stat = os.fstat(self.root_fd)
            current = os.stat(self.path.name, dir_fd=parent, follow_symlinks=False)
            require((current.st_dev, current.st_ino) ==
                    (self.root_stat.st_dev, self.root_stat.st_ino), "Fresh root identity changed")
            os.fsync(parent)
            self.claim = publish_json(self.root_fd, "RESTORE_CLAIM.json",
                 dict(schema=SCHEMA + ".restore-claim", status="INCOMPLETE",
                      manifest_sha256=manifest_sha256, restore_root=str(self.path),
                      publication="Atomic mkdir claim; require PASS exit/report, completion marker and no failure marker",
                      original_paths_written=False))
        except BaseException:
            if self.root_fd is not None:
                os.close(self.root_fd)
                self.root_fd = None
            raise
        finally:
            os.close(parent)

    def _parent(self, name):
        pieces = safe_path(name).split("/")
        fd = os.dup(self.root_fd)
        try:
            for component in pieces[:-1]:
                replacement = os.open(component, os.O_RDONLY | os.O_DIRECTORY |
                                      os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                os.close(fd)
                fd = replacement
            return fd, pieces[-1]
        except BaseException:
            os.close(fd)
            raise

    def directory(self, row):
        parent, name = self._parent(row["path"])
        try:
            os.mkdir(name, 0o700, dir_fd=parent)
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=parent)
            try:
                os.fchmod(fd, 0o700)
                observed = os.fstat(fd)
                self.directories[row["path"]] = (row["mode"], observed.st_dev, observed.st_ino)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.fsync(parent)
        finally:
            os.close(parent)

    def file(self, row):
        parent, name = self._parent(row["path"])
        try:
            fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=parent)
        except BaseException:
            os.close(parent)
            raise
        self.open_files[fd] = (parent, name, row["path"])
        return fd

    def write(self, fd, raw):
        require(fd in self.open_files, "Unowned restore descriptor")
        write_all(fd, raw)

    def abort_file(self, fd):
        owned = self.open_files.pop(fd, None)
        if owned is not None:
            try:
                os.close(fd)
            finally:
                os.close(owned[0])

    def finish_file(self, fd, row):
        require(fd in self.open_files, "Missing restore file ownership")
        parent, name, path = self.open_files[fd]
        try:
            os.fsync(fd)
            observed = os.fstat(fd)
            require(stat.S_ISREG(observed.st_mode) and observed.st_size == row["bytes"],
                    "Restored file size/kind differs")
            hasher, git = hashlib.sha256(), git_hasher(row["bytes"])
            offset = 0
            while offset < row["bytes"]:
                raw = os.pread(fd, min(READ_CHUNK, row["bytes"]-offset), offset)
                require(raw, "Truncated restored file")
                hasher.update(raw)
                git.update(raw)
                offset += len(raw)
            require(os.pread(fd, 1, row["bytes"]) == b""
                    and hasher.hexdigest() == row["sha256"]
                    and git.hexdigest() == row["git_blob"], "Restored complete file bytes differ")
            os.fchmod(fd, row["mode"])
            os.fsync(fd)
            observed = os.fstat(fd)
            require(stat.S_IMODE(observed.st_mode) == row["mode"], "Restored file mode differs")
            current = os.stat(name, dir_fd=parent, follow_symlinks=False)
            require(stat_identity(current) == stat_identity(observed), "Restored file path changed")
            self.states[path] = stat_identity(observed)
            os.fsync(parent)
        finally:
            self.abort_file(fd)


    def finish(self, members, counts, archive):
        require(not self.open_files, "A restore descriptor remains open")
        expected_children = {"": {"RESTORE_CLAIM.json"}}
        for row in members:
            pieces = row["path"].split("/")
            parent = "/".join(pieces[:-1])
            expected_children.setdefault(parent, set()).add(pieces[-1])
            if row["kind"] == "directory":
                expected_children.setdefault(row["path"], set())
            else:
                parent_fd, name = self._parent(row["path"])
                try:
                    observed = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                    require(stat_identity(observed) == self.states[row["path"]],
                            "Restored member changed after full readback")
                finally:
                    os.close(parent_fd)
        for path, expected in expected_children.items():
            fd = os.dup(self.root_fd)
            try:
                for component in path.split("/") if path else ():
                    replacement = os.open(component, os.O_RDONLY | os.O_DIRECTORY |
                                          os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                    os.close(fd)
                    fd = replacement
                require(set(os.listdir(fd)) == expected, "Unexpected restored directory entries: " + path)
            finally:
                os.close(fd)
        for path in sorted(self.directories, key=lambda name: (name.count("/"), name), reverse=True):
            wanted, device, inode = self.directories[path]
            parent_fd, name = self._parent(path)
            try:
                fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                             dir_fd=parent_fd)
                try:
                    observed = os.fstat(fd)
                    require((observed.st_dev, observed.st_ino) == (device, inode),
                            "Restored directory identity changed")
                    os.fchmod(fd, wanted)
                    os.fsync(fd)
                    require(stat.S_IMODE(os.fstat(fd).st_mode) == wanted, "Restored directory mode differs")
                finally:
                    os.close(fd)
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
        current = os.stat(str(self.path), follow_symlinks=False)
        require((current.st_dev, current.st_ino) == (self.root_stat.st_dev, self.root_stat.st_ino),
                "Fresh restore root was replaced")
        completion = dict(schema=SCHEMA + ".restore", status="FILE_ONLY_RESTORED",
             restore_root=str(self.path), counts=counts, archive=archive,
             member_bytes_read_back=True, member_modes_preserved=True,
             original_paths_written=False, whole_tree_atomic_rename=False,
             publication="Atomic fresh-root claim and final exclusive completion marker")
        marker = publish_json(self.root_fd, "RESTORE_COMPLETE.json", completion)
        self.complete = True
        return dict(completion, completion_marker=marker, claim=self.claim)

    def failure(self, error):
        if self.root_fd is not None and not self.complete:
            return publish_json(self.root_fd, "RESTORE_FAILED.json",
                 dict(schema=SCHEMA + ".restore-failure", status="INCOMPLETE",
                      restore_root=str(self.path), error=repr(error),
                      partial_root_preserved=True, original_paths_written=False))

    def close(self):
        for fd in list(self.open_files):
            self.abort_file(fd)
        if self.root_fd is not None:
            os.close(self.root_fd)
            self.root_fd = None


FILE_ONLY = dict(new_compilers=0, new_targets=0, new_decoders=0, new_guests=0)
FILE_KEYS = ("path", "bytes", "sha256", "git_blob", "mode")
REFERENCE_LOGICAL = "tests/linux_cpumask_next_wrap_v1_reference.py"
REFERENCE_INSERTION = ' "-Wno-type-limits",'
MAX_CAPTURE = 128 * 1024 * 1024
REQUIRED_ROLES = {"c_r1_failure", "c_r2_success", "hia_build", "native_run", "ordinary",
                  "protected", "protected_process", "saved_replay", "operator_receipts"}
TOOL_ROLES = {"c-compiler", "c-as", "c-cc1", "c-collect2", "c-ld", "python", "objdump"}
NATIVE_SCHEMA = "heptakernel.linux-cpumask-next-wrap-native.v1"
REPORT_TERMINALS = {
    "c_r1_failure": ("heptakernel.linux-cpumask-next-wrap-reference.v1", "FAIL"),
    "c_r2_success": ("heptakernel.linux-cpumask-next-wrap-reference.v1", "BUILT"),
    "hia_build": (NATIVE_SCHEMA + ".build", "COMPILED"),
    "native_run": (NATIVE_SCHEMA, "PASS"),
    "ordinary": (NATIVE_SCHEMA + ".part", "PASS"),
    "protected": (NATIVE_SCHEMA + ".part", "PASS"),
    "protected_process": (NATIVE_SCHEMA + ".protected-process", "PASS"),
    "saved_replay": (NATIVE_SCHEMA + ".saved-replay", "PASS"),
}


def equal(observed, expected):
    if type(observed) is not type(expected):
        return False
    if type(expected) is dict:
        return set(observed) == set(expected) and all(equal(observed[key], value) for key, value in expected.items())
    if type(expected) is list:
        return len(observed) == len(expected) and all(equal(a, b) for a, b in zip(observed, expected))
    return observed == expected


def metadata_identity(row, name):
    fields(row, ("path", "bytes", "sha256", "git_blob"), name)
    flat_name(row["path"])
    integer(row["bytes"], 1, MAX_JSON, name + ".bytes")
    digest(row["sha256"], name + ".sha256")
    digest(row["git_blob"], name + ".git_blob", git=True)


def roots(value):
    require(type(value) is list and len(value) == 3, "Expected exactly campaign, transfer and tools roots")
    seen = set()
    for row in value:
        fields(row, ("name", "archive_prefix", "original_path", "kind"), "root")
        require(row["name"] in ("campaign", "transfer", "tools") and row["name"] not in seen,
                "Unknown or repeated root")
        seen.add(row["name"])
        require(row["archive_prefix"] == row["name"], "Root namespace differs")
        wanted_kind = "files" if row["name"] == "tools" else "tree"
        require(row["kind"] == wanted_kind, "Root kind differs")
        original = row["original_path"]
        require(type(original) is str and PurePosixPath(original).is_absolute()
                and PurePosixPath(original).as_posix() == original
                and all(part not in (".", "..") for part in original.split("/")),
                "Invalid original root mapping")
        original.encode("utf-8", "strict")
        if original != "/":
            safe_path(original[1:])
    require(seen == {"campaign", "transfer", "tools"}, "Missing root namespace")


def check_manifest(value):
    fields(value, ("schema", "status", "scope", "members", "archive", "parts",
                   "counts", "roots", "file_only"), "capsule")
    require(value["schema"] == "heptakernel.cpumask-next-wrap-capsule.v1"
            and value["status"] == "FILE_CAPSULE_COMPLETE", "Incomplete capsule manifest")
    for name in ("scope", "members"):
        metadata_identity(value[name], name)
        require(value[name]["path"] == name + ".json", "Metadata filename differs")
    archive = fields(value["archive"], ("gzip_bytes", "gzip_sha256", "gzip_git_blob",
                                        "tar_bytes", "tar_sha256"), "archive")
    integer(archive["gzip_bytes"], 1, MAX_COMPRESSED, "gzip bytes")
    integer(archive["tar_bytes"], 1024, MAX_TAR, "tar bytes")
    require(archive["tar_bytes"] % 512 == 0, "Committed tar has a partial block")
    digest(archive["gzip_sha256"], "gzip SHA256")
    digest(archive["gzip_git_blob"], "gzip Git", git=True)
    digest(archive["tar_sha256"], "tar SHA256")
    require(type(value["parts"]) is list and value["parts"], "Missing ordered parts")
    require(len(value["parts"]) <= (MAX_COMPRESSED+PART_LIMIT-1)//PART_LIMIT, "Excessive part count")
    total = 0
    for index, row in enumerate(value["parts"]):
        fields(row, ("index", *FILE_KEYS), "part")
        integer(row["index"], 0, len(value["parts"])-1, "part index")
        require(row["index"] == index and row["path"] == "archive.part-%04d" % index,
                "Missing, duplicate or out-of-order part")
        integer(row["bytes"], 1, PART_LIMIT, "part bytes")
        integer(row["mode"], 0, 0o777, "part mode")
        require(row["mode"] == 0o644, "Part file mode differs")
        digest(row["sha256"], "part SHA256")
        digest(row["git_blob"], "part Git", git=True)
        total += row["bytes"]
    require(total == archive["gzip_bytes"], "Part lengths do not cover the whole gzip")
    counts = fields(value["counts"], ("files", "directories", "source_bytes"), "counts")
    integer(counts["files"], 1, MAX_MEMBERS, "file count")
    integer(counts["directories"], 3, MAX_MEMBERS, "directory count")
    require(counts["files"]+counts["directories"] <= MAX_MEMBERS, "Too many members")
    integer(counts["source_bytes"], 0, archive["tar_bytes"], "source bytes")
    roots(value["roots"])
    require(equal(value["file_only"], FILE_ONLY), "File-only scope changed")


def check_members(value, manifest):
    fields(value, ("schema", "members"), "members document")
    require(value["schema"] == "heptakernel.cpumask-next-wrap-members.v1", "Member schema differs")
    entries = value["members"]
    require(type(entries) is list and len(entries) ==
            manifest["counts"]["files"]+manifest["counts"]["directories"], "Member count differs")
    table, counts = {}, dict(files=0, directories=0, source_bytes=0)
    previous = None
    for row in entries:
        fields(row, ("path", "kind", "mode", "bytes", "sha256", "git_blob"), "member")
        name = safe_path(row["path"])
        require(name.split("/")[0] in ("campaign", "transfer", "tools")
                and name.split("/")[0] not in RESERVED, "Member escapes fixed namespace")
        require(name not in table and (previous is None or previous < name),
                "Duplicate or out-of-order member")
        previous = name
        integer(row["mode"], 0, 0o777, "member mode")
        integer(row["bytes"], 0, MAX_TAR, "member bytes")
        if row["kind"] == "directory":
            require(row["bytes"] == 0 and row["sha256"] is None and row["git_blob"] is None,
                    "Directory has fabricated content")
            counts["directories"] += 1
        else:
            require(row["kind"] == "file", "Only regular files and explicit directories are accepted")
            digest(row["sha256"], "member SHA256")
            digest(row["git_blob"], "member Git", git=True)
            counts["files"] += 1
            counts["source_bytes"] += row["bytes"]
        parent = str(PurePosixPath(name).parent)
        if parent != ".":
            require(parent in table and table[parent]["kind"] == "directory",
                    "Member parent was not explicitly declared")
        table[name] = row
    require(equal(counts, manifest["counts"]), "Complete member totals differ")
    for name in ("campaign", "transfer", "tools"):
        require(name in table and table[name]["kind"] == "directory", "Missing explicit root directory")
    return table


def bind_member(row, table, label):
    name = safe_path(row["path"])
    require(name in table and table[name]["kind"] == "file", "Missing bound regular member: " + label)
    expected = {key: table[name][key] for key in FILE_KEYS}
    actual = {key: row[key] for key in FILE_KEYS}
    require(equal(actual, expected), "Bound member identity differs: " + label)


def subset(observed, expected, route):
    require(type(observed) is type(expected), "Report value type differs: " + route)
    if type(expected) is dict:
        require(set(expected) <= set(observed), "Missing report fields: " + route)
        for key, value in expected.items():
            subset(observed[key], value, route + "." + key)
    elif type(expected) is list:
        require(len(observed) == len(expected), "Report list length differs: " + route)
        for index, (actual, value) in enumerate(zip(observed, expected)):
            subset(actual, value, route + "[" + str(index) + "]")
    else:
        require(observed == expected, "Report value differs: " + route)


def check_scope(value, manifest, table):
    fields(value, ("schema", "roots", "required_files", "source_inputs", "tools",
                   "report_contracts", "reference_fix", "preparation_files", "file_only"), "scope")
    require(value["schema"] == "heptakernel.cpumask-next-wrap-scope.v1", "Scope schema differs")
    require(equal(value["roots"], manifest["roots"]) and equal(value["file_only"], FILE_ONLY),
            "Scope roots or file-only counters differ")
    required_by_role = {}
    for label in ("required_files", "preparation_files"):
        rows = value[label]
        require(type(rows) is list and rows, "Missing " + label)
        roles = set()
        for row in rows:
            fields(row, ("role", *FILE_KEYS), label)
            role = row["role"]
            require(type(role) is str and role and role not in roles, "Duplicate/invalid scope role")
            roles.add(role)
            bind_member(row, table, role)
            if label == "required_files":
                required_by_role[role] = row
    require(set(required_by_role) == REQUIRED_ROLES, "Incomplete required original report/receipt roles")
    qualified = [name for name, row in table.items() if row["kind"] == "file"
                 and name.startswith("campaign/qualified-tools/")]
    require(len(qualified) == 43, "Expected exactly forty-three retained qualified-tool files")
    sources = value["source_inputs"]
    require(type(sources) is list and len(sources) == 119, "Expected the original 119-source native closure")
    logical_sources = set()
    for row in sources:
        fields(row, ("logical_path", *FILE_KEYS), "source input")
        logical = safe_path(row["logical_path"])
        require(logical not in logical_sources, "Repeated logical source input")
        logical_sources.add(logical)
        require(row["path"] == "campaign/worktree-r2/" + logical, "Current source mapping differs")
        bind_member(row, table, logical)
    tools = value["tools"]
    require(type(tools) is list and len(tools) == 7, "Expected C compiler/four helpers, Python and objdump")
    original_tool_root = PurePosixPath(next(row["original_path"] for row in value["roots"]
                                           if row["name"] == "tools"))
    tool_roles = set()
    for row in tools:
        fields(row, ("role", "original_path", *FILE_KEYS), "external tool")
        require(type(row["role"]) is str and row["role"] and row["role"] not in tool_roles,
                "Duplicate or invalid tool role")
        tool_roles.add(row["role"])
        original = row["original_path"]
        require(type(original) is str and PurePosixPath(original).is_absolute()
                and PurePosixPath(original).as_posix() == original
                and all(part not in (".", "..") for part in original.split("/")),
                "Noncanonical original tool path")
        require(original != "/", "Original tool path cannot be a directory root")
        safe_path(original[1:])
        require(PurePosixPath(original).is_relative_to(original_tool_root),
                "Tool original path escapes its declared root mapping")
        require(row["path"].startswith("tools/") and row["path"].count("/") == 1,
                "External tool archive mapping differs")
        bind_member(row, table, row["role"])
    require(tool_roles == TOOL_ROLES, "External tool roles differ")
    fix = fields(value["reference_fix"],
                 ("before_path", "after_path", "inserted_text", "preserved_paths"), "reference correction")
    require(fix["before_path"] == "campaign/worktree/" + REFERENCE_LOGICAL
            and fix["after_path"] == "campaign/worktree-r2/" + REFERENCE_LOGICAL
            and fix["inserted_text"] == REFERENCE_INSERTION, "Original C correction contract differs")
    preserved = fix["preserved_paths"]
    require(type(preserved) is list and len(preserved) == 70
            and all(type(name) is str for name in preserved)
            and preserved == sorted(set(preserved))
            and REFERENCE_LOGICAL in preserved, "Incomplete original 70-source correction scope")
    capture = set()
    for logical in preserved:
        safe_path(logical)
        require(logical in logical_sources, "Original C source is outside the recorded native closure")
        for prefix in ("campaign/worktree/", "campaign/worktree-r2/"):
            name = prefix + logical
            require(name in table and table[name]["kind"] == "file", "Missing original correction member")
            capture.add(name)
    contracts = value["report_contracts"]
    require(type(contracts) is list and contracts, "Missing original report contracts")
    roles = set()
    for row in contracts:
        fields(row, ("role", "path", "expected"), "report contract")
        role = row["role"]
        require(type(role) is str and role not in roles and role in required_by_role,
                "Report contract has no unique required-file role")
        roles.add(role)
        require(row["path"] == required_by_role[role]["path"], "Report role/path binding differs")
        require(type(row["expected"]) is dict and row["expected"], "Empty/untyped report contract")
        require(role in REPORT_TERMINALS, "Operator receipts are opaque and must not be reparsed")
        schema, status = REPORT_TERMINALS[role]
        require(row["expected"].get("schema") == schema and row["expected"].get("status") == status,
                "Required original terminal contract differs")
        require(table[row["path"]]["bytes"] <= MAX_JSON, "Report exceeds strict JSON limit")
        capture.add(row["path"])
    require(roles == set(REPORT_TERMINALS), "Incomplete original report contracts")
    require(sum(table[name]["bytes"] for name in capture) <= MAX_CAPTURE,
            "Retained report/source comparison data exceeds its memory bound")
    return capture


def check_retained_reports(captured, scope, table):
    contracts = []
    parsed = {}
    for row in scope["report_contracts"]:
        observed = strict(captured[row["path"]])
        subset(observed, row["expected"], row["role"])
        parsed[row["role"]] = observed
        contracts.append(dict(role=row["role"], path=row["path"],
                              sha256=table[row["path"]]["sha256"],
                              status="EXACT_BYTES_AND_TYPED_CONTRACT_MATCH"))
    preserved, corrected = [], None
    for logical in scope["reference_fix"]["preserved_paths"]:
        before = "campaign/worktree/" + logical
        after = "campaign/worktree-r2/" + logical
        require(table[before]["mode"] == table[after]["mode"], "Original C source mode changed")
        if logical == REFERENCE_LOGICAL:
            insertion = REFERENCE_INSERTION.encode("ascii")
            require(insertion not in captured[before] and captured[after].count(insertion) == 1,
                    "Reference correction insertion is not unique")
            require(captured[after].replace(insertion, b"", 1) == captured[before],
                    "Reference correction contains an additional source change")
            require(len(captured[after])-len(captured[before]) == 20,
                    "Reference correction is not exactly twenty bytes")
            corrected = dict(logical_path=logical, before_path=before, after_path=after,
                             before_sha256=table[before]["sha256"],
                             after_sha256=table[after]["sha256"], inserted_bytes=20)
        else:
            require(captured[before] == captured[after], "An original C closure source changed: " + logical)
            preserved.append(logical)
    require(len(preserved) == 69 and corrected is not None, "Incomplete exact C correction comparison")
    return dict(report_contracts=contracts, source_inputs=len(scope["source_inputs"]),
                external_tools=len(scope["tools"]),
                original_file_bindings=bind_original_files(parsed, scope, table),
                reference_fix=dict(status="ONE_EXACT_INSERTION", unchanged_paths=preserved,
                                   unchanged_source_count=69, corrected=corrected),
                original_semantic_verifiers_reexecuted=False)




def bind_original_files(parsed, scope, table):
    """Cross-check retained file metadata; never invoke an original verifier."""
    campaign = next(row for row in scope["roots"] if row["name"] == "campaign")
    original_root = PurePosixPath(campaign["original_path"])
    required = {row["role"]: row for row in scope["required_files"]}
    source_sets = {
        "c_r1_failure": (set(scope["reference_fix"]["preserved_paths"]), "worktree", "inputs"),
        "c_r2_success": (set(scope["reference_fix"]["preserved_paths"]), "worktree-r2", "inputs"),
        "hia_build": ({row["logical_path"] for row in scope["source_inputs"]}, "worktree-r2", "source-inputs"),
    }
    checked = {}
    for role, (wanted_names, source_tree, copy_tree) in source_sets.items():
        original = parsed[role]
        require(type(original) is dict and type(original.get("source_inputs")) is dict,
                "Original report has no source-input map")
        rows = original["source_inputs"]
        require(set(rows) == wanted_names, "Original report source-input inventory differs: " + role)
        raw_output = original["output"]
        require(type(raw_output) is str and PurePosixPath(raw_output).is_absolute()
                and str(PurePosixPath(raw_output)) == raw_output, "Noncanonical original output path")
        relative_output = str(PurePosixPath(raw_output).relative_to(original_root))
        safe_path(relative_output)
        archive_output = "campaign/" + relative_output
        require(required[role]["path"] == archive_output + "/report.json",
                "Original report output/path binding differs")
        bound = []
        for logical in sorted(wanted_names):
            source_name = "campaign/" + source_tree + "/" + logical
            copy_name = archive_output + "/" + copy_tree + "/" + logical
            require(source_name in table and copy_name in table
                    and table[source_name]["kind"] == table[copy_name]["kind"] == "file",
                    "Missing retained original input or source snapshot")
            source = table[source_name]
            expected = dict(path=str(original_root / source_tree / logical),
                            bytes=source["bytes"], sha256=source["sha256"], mode=source["mode"])
            require(equal(rows[logical], expected), "Original source identity/path/mode differs: " + role + ":" + logical)
            require(all(equal(table[copy_name][key], source[key])
                        for key in ("bytes", "sha256", "git_blob", "mode")),
                    "Original source snapshot bytes/mode differ: " + copy_name)
            bound.append(dict(logical_path=logical, source=source_name, snapshot=copy_name,
                              bytes=source["bytes"], sha256=source["sha256"], mode=source["mode"]))
        checked[role] = dict(source_count=len(bound), snapshots_bound=len(bound), inputs=bound)
    external = {row["role"]: row for row in scope["tools"]}
    observed_tools = {"c-compiler": parsed["c_r2_success"]["compiler"],
                      "python": parsed["native_run"]["runtime"]["python"],
                      "objdump": parsed["saved_replay"]["execution_audit"]["decoder"]}
    for role in ("as", "cc1", "collect2", "ld"):
        observed_tools["c-" + role] = parsed["c_r2_success"]["toolchain"][role]
    for role, observed in observed_tools.items():
        saved = external[role]
        expected = dict(path=saved["original_path"], bytes=saved["bytes"], sha256=saved["sha256"])
        require(equal(observed, expected), "Original qualified report/tool identity differs: " + role)
    return dict(source_reports=checked, qualified_tool_files=43,
                external_tool_roles=sorted(observed_tools),
                original_input_snapshot_metadata_matched=True,
                original_qualification_reexecuted=False)


def source_identity():
    path = Path(__file__).resolve(strict=True)
    parent = os.open(str(path.parent), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        raw, identity, state = read_small(parent, path.name)
        return dict(identity, path=str(path)), state
    finally:
        os.close(parent)


def approve_output_destinations(manifest, restore_root, report_destination):
    require(report_destination is not None, "An explicit report destination is required")
    for label, candidate in (("restore", restore_root), ("report", report_destination)):
        if candidate is None:
            continue
        path = Path(candidate)
        require(path.is_absolute() and path.name not in ("", ".", "..")
                and path.parent.resolve(strict=True) == path.parent,
                "Output destination must have an absolute canonical existing parent: " + label)
        for root in manifest["roots"]:
            original = Path(root["original_path"])
            require(not path.is_relative_to(original),
                    "Refusing output inside an original source root: " + label + ":" + root["name"])


def readback(directory, expected_manifest_sha256, restore_root=None, *, report_destination):
    report = dict(schema=SCHEMA, status="RUNNING", directory=str(directory),
                  expected_manifest_sha256=expected_manifest_sha256,
                  restore_root=None if restore_root is None else str(restore_root),
                  file_only=dict(FILE_ONLY),
                  original_qualification_reexecuted=False)
    directory_fd = None
    parts = restore = None
    metadata_states = {}
    outputs_approved = False
    try:
        digest(expected_manifest_sha256, "expected manifest SHA256")
        directory = Path(directory)
        require(directory.is_absolute() and directory.resolve(strict=True) == directory,
                "Capsule directory must be an absolute canonical existing path")
        directory_fd = os.open(str(directory), os.O_RDONLY | os.O_DIRECTORY |
                               os.O_NOFOLLOW | os.O_CLOEXEC)
        directory_stat = os.fstat(directory_fd)
        own_source, own_state = source_identity()
        report["reader"] = own_source
        raw, capsule_identity, state = read_small(directory_fd, "capsule.json")
        metadata_states["capsule.json"] = state
        require(capsule_identity["sha256"] == expected_manifest_sha256,
                "Manifest differs from the caller's fixed identity")
        manifest = strict(raw)
        check_manifest(manifest)
        approve_output_destinations(manifest, restore_root, report_destination)
        outputs_approved = True
        declared_parts = {row["path"] for row in manifest["parts"]}
        observed_parts = {name for name in os.listdir(directory_fd) if name.startswith("archive.part-")}
        require(observed_parts == declared_parts, "Missing or additional capsule part names")
        report["manifest"] = capsule_identity
        documents = {}
        report["metadata"] = {}
        for name in ("scope", "members"):
            descriptor = manifest[name]
            raw, actual, state = read_small(directory_fd, descriptor["path"], descriptor["bytes"])
            require(equal({key: actual[key] for key in descriptor}, descriptor),
                    "Committed metadata file identity differs: " + name)
            metadata_states[descriptor["path"]] = state
            report["metadata"][name] = actual
            documents[name] = strict(raw)
        table = check_members(documents["members"], manifest)
        capture_paths = check_scope(documents["scope"], manifest, table)
        reader_copies = [row["path"] for row in table.values() if row["kind"] == "file"
                        and all(equal(row[key], own_source[key]) for key in ("bytes", "sha256", "git_blob"))]
        require(reader_copies, "The executing reader source is not retained in the capsule")
        report["reader_retained_paths"] = reader_copies
        if restore_root is not None:
            restore_root = Path(restore_root)
            require(not restore_root.is_relative_to(directory),
                    "Restore root must be outside the capsule input directory")
            restore = Restore(restore_root, expected_manifest_sha256)
        parts = Parts(directory_fd, manifest["parts"], manifest["archive"]["gzip_bytes"])
        tar = GzipTar(parts, manifest["archive"]["tar_bytes"])
        counts, offsets, captured = read_tar(tar, documents["members"]["members"], restore, capture_paths)
        compressed, expanded = parts.finish(), tar.finish()
        archive = dict(gzip_bytes=compressed["bytes"], gzip_sha256=compressed["sha256"],
                       gzip_git_blob=compressed["git_blob"],
                       tar_bytes=expanded["bytes"], tar_sha256=expanded["sha256"])
        require(equal(archive, manifest["archive"]), "Whole concatenated gzip/tar identity differs")
        require(equal(counts, manifest["counts"]), "Read member totals differ")
        retained = check_retained_reports(captured, documents["scope"], table)
        parts.check_paths()
        for name, state in metadata_states.items():
            current = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            require(stat_identity(current) == state, "Metadata changed after read: " + name)
        current_dir = os.stat(str(directory), follow_symlinks=False)
        require((current_dir.st_dev, current_dir.st_ino) ==
                (directory_stat.st_dev, directory_stat.st_ino), "Capsule directory was replaced")
        current_source, current_state = source_identity()
        require(equal(current_source, own_source) and current_state == own_state,
                "Executing reader source changed during file readback")
        restored = None if restore is None else restore.finish(
            documents["members"]["members"], counts, archive)
        report.update(status="PASS", archive=archive, counts=counts, parts=parts.receipts,
                      tar_member_offsets=offsets, scope_verification=retained,
                      restored=restored, input_paths_unchanged=True,
                      complete_member_bytes_and_modes_verified=True,
                      member_symlinks_hardlinks_sparse_or_extensions=False)
    except BaseException as error:
        if not outputs_approved:
            raise
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        if restore is not None:
            try:
                report["restore_failure"] = restore.failure(error)
            except BaseException as cleanup:
                report["restore_failure_record_error"] = repr(cleanup)
    finally:
        if parts is not None:
            parts.close()
        if restore is not None:
            restore.close()
        if directory_fd is not None:
            os.close(directory_fd)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument("--expected-manifest-sha256", required=True)
    parser.add_argument("--restore-root", type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    report_parent = None
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
                "Use isolated -I -S -B Python for file-only readback")
        report_path, report_parent = parent_directory(args.report)
        if args.restore_root is not None:
            require(report_path != args.restore_root and not report_path.is_relative_to(args.restore_root),
                    "Reader report must be outside the new restore root")
        if report_path.parent == args.directory:
            require(report_path.name not in ("capsule.json", "scope.json", "members.json")
                    and not report_path.name.startswith("archive.part-"),
                    "Reader report must not occupy a capsule input name")
        try:
            os.stat(report_path.name, dir_fd=report_parent, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise ValueError("Reader report already exists; refusing overwrite")
        result = readback(args.directory, args.expected_manifest_sha256, args.restore_root,
                          report_destination=report_path)
        published = publish_json(report_parent, report_path.name, result)
        print(json.dumps(dict(status=result["status"], report=dict(published, path=str(report_path)),
                              file_only=dict(FILE_ONLY)), sort_keys=True))
        return 0 if result["status"] == "PASS" else 1
    except BaseException:
        traceback.print_exc()
        return 1
    finally:
        if report_parent is not None:
            os.close(report_parent)


if __name__ == "__main__":
    raise SystemExit(main())
