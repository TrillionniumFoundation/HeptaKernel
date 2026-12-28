#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Inert archive and identity refusal checks for the production toolchain restorer."""
from __future__ import annotations
import copy
import ctypes
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import restore_hia_production_runtime_toolchains_v1 as subject

NAME = "profiles/core/compiler"
BODY = b"inert archive fixture; this is not executable code"
ROW = dict(bytes=len(BODY), sha256=subject.sha(BODY), mode=0o755)


def archive(rows):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:xz") as output:
        for name, raw, kind, mode in rows:
            member = tarfile.TarInfo(name)
            member.type = kind
            member.mode = mode
            member.size = len(raw) if kind in (tarfile.REGTYPE, tarfile.AREGTYPE) else 0
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                member.linkname = "../../outside"
            output.addfile(member, io.BytesIO(raw) if member.isfile() else None)
    return stream.getvalue()


def regular(name=NAME, body=BODY, mode=0o755):
    return name, body, tarfile.REGTYPE, mode


class RestoreRefusals(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-production-restore-controls-")
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name).resolve()

    def admitted(self, raw, expected=None, maximum=None):
        return list(subject.checked_members(raw, {NAME:dict(ROW)} if expected is None else expected,
                    len(BODY) if maximum is None else maximum))

    def test_regular_member_roundtrip(self):
        result = self.admitted(archive([regular()]))
        self.assertEqual([(name, raw) for name, raw, _ in result], [(NAME, BODY)])

    def test_rejects_unsafe_paths_and_nonregular_members(self):
        for name in ("/absolute", "../outside", "profiles/../outside", "profiles//core", "./file", "a\\b"):
            with self.subTest(path=name), self.assertRaises(AssertionError):
                self.admitted(archive([regular(name=name)]))
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE, tarfile.CHRTYPE, tarfile.FIFOTYPE):
            with self.subTest(kind=kind), self.assertRaises(AssertionError):
                self.admitted(archive([(NAME, b"", kind, 0o755)]))

    def test_rejects_duplicate_unknown_and_missing_members(self):
        for rows in ([regular(), regular()], [regular(), regular(name="unexpected")], []):
            with self.subTest(rows=len(rows)), self.assertRaises(AssertionError):
                self.admitted(archive(rows))

    def test_rejects_wrong_bytes_size_mode_and_payload_bound(self):
        changed = bytes([BODY[0] ^ 1]) + BODY[1:]
        candidates = [
            (archive([regular(body=changed)]), {NAME:dict(ROW)}, len(BODY)),
            (archive([regular(body=BODY+b"x")]), {NAME:dict(ROW)}, len(BODY)),
            (archive([regular(mode=0o777)]), {NAME:dict(ROW)}, len(BODY)),
            (archive([regular()]), {NAME:dict(ROW)}, len(BODY)-1),
            (archive([regular()]), {NAME:dict(ROW, mode=0o4755)}, len(BODY)),
            (archive([regular()]), {NAME:dict(ROW, bytes=True)}, len(BODY)),
        ]
        for raw, expected, bound in candidates:
            with self.subTest(expected=expected, bound=bound), self.assertRaises(AssertionError):
                self.admitted(raw, expected, bound)

    def test_pinned_regular_input_and_duplicate_json(self):
        path = self.directory / "input"
        path.write_bytes(BODY)
        self.assertEqual(subject.read_regular(path, ROW), BODY)
        path.write_bytes(bytes([BODY[0]^1])+BODY[1:])
        with self.assertRaises(AssertionError):
            subject.read_regular(path, ROW)
        link = self.directory / "link"
        link.symlink_to(path)
        with self.assertRaises(AssertionError):
            subject.read_regular(link)
        hardlink = self.directory / "hardlink"
        os.link(path, hardlink)
        with self.assertRaises(AssertionError):
            subject.read_regular(path)
        with self.assertRaises(AssertionError):
            subject.checked_json(b'{"field":1,"field":2}')

    def test_catalog_pin_refuses_modified_same_length_bytes(self):
        catalog, raw = subject.load_catalog()
        self.assertEqual(catalog["profile_order"], list(subject.PROFILE_ORDER))
        changed = self.directory / "capsules.json"
        changed.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        with patch.object(subject, "CATALOG", changed), self.assertRaises(AssertionError):
            subject.load_catalog()


    def test_output_boundaries(self):
        fresh = self.directory / "fresh"
        self.assertEqual(subject.fresh_output(fresh), fresh)
        self.assertFalse(fresh.exists())
        for candidate in (Path("relative"), self.directory, subject.ROOT / "new-restoration-output"):
            with self.subTest(path=str(candidate)), self.assertRaises(AssertionError):
                subject.fresh_output(candidate)
        link = self.directory / "linked-output"
        link.symlink_to(self.directory)
        with self.assertRaises(AssertionError):
            subject.fresh_output(link)

    def test_descriptor_writer_rejects_link_parent_and_traversal(self):
        root = self.directory / "output"
        outside = self.directory / "outside"
        root.mkdir()
        outside.mkdir()
        (root / "profiles").symlink_to(outside, target_is_directory=True)
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with self.assertRaises(OSError):
                subject.write_member(fd, NAME, BODY, 0o755)
            with self.assertRaises(AssertionError):
                subject.write_member(fd, "../outside/file", BODY, 0o755)
            self.assertEqual(list(outside.iterdir()), [])
        finally:
            os.close(fd)

    def test_complete_tree_identity(self):
        root = self.directory / "output"
        root.mkdir()
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            subject.write_member(fd, NAME, BODY, 0o755)
        finally:
            os.close(fd)
        subject.verify_tree(root, {NAME:ROW})
        extra = root / "extra"
        extra.write_bytes(b"unlisted")
        with self.assertRaises(AssertionError):
            subject.verify_tree(root, {NAME:ROW})
        extra.unlink()
        (root/NAME).write_bytes(bytes([BODY[0]^1])+BODY[1:])
        with self.assertRaises(AssertionError):
            subject.verify_tree(root, {NAME:ROW})
        (root/NAME).write_bytes(BODY)
        (root/NAME).chmod(0o644)
        with self.assertRaises(AssertionError):
            subject.verify_tree(root, {NAME:ROW})

    def test_qualification_guard_blocks_execution_and_external_data(self):
        output = self.directory / "restored"
        output.mkdir()
        outside = self.directory / "external-data"
        outside.write_bytes(b"owned synthetic fixture")
        with subject.qualification_guard(output) as (events, reads):
            with self.assertRaises(AssertionError):
                subprocess.run(["/usr/bin/true"], check=True)
        self.assertEqual(len(events), 1)
        with subject.qualification_guard(output) as (events, reads):
            with self.assertRaises(AssertionError):
                ctypes.CDLL(str(output/"not-a-real-library.so"))
        self.assertEqual(len(events), 1)
        with subject.qualification_guard(output) as (events, reads):
            with self.assertRaises(AssertionError):
                outside.read_bytes()
        self.assertEqual(reads, [str(outside)])
        with subject.qualification_guard(output) as (events, reads):
            with self.assertRaises(AssertionError):
                output.chmod(0o700)
        self.assertEqual(len(events), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
