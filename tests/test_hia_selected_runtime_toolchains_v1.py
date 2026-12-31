#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Small real archive fixtures for selective restoration; no compiler execution."""
from __future__ import annotations
import copy
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import restore_hia_selected_runtime_toolchains_v1 as subject

def identity(raw,mode=0o644):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),mode=mode)

def capsule(root,entries,expected):
    archive=root/"fixture.tar.xz"
    with tarfile.open(archive,"w:xz") as target:
        for name,raw,kind,mode in entries:
            info=tarfile.TarInfo(name);info.type=kind;info.mode=mode
            if kind==tarfile.SYMTYPE:
                info.linkname="../outside";info.size=0
                target.addfile(info)
            else:
                info.size=len(raw);target.addfile(info,io.BytesIO(raw))
    manifest=root/"manifest.json"
    manifest.write_text(json.dumps(dict(schema="test.selective-capsule.v1",files=expected),sort_keys=True)+"\n")
    catalog=dict(capsules=dict(fixture=dict(
        archive=dict(path=archive.name,**identity(archive.read_bytes())),
        manifest=dict(path=manifest.name,**identity(manifest.read_bytes())),
        manifest_schema="test.selective-capsule.v1",members_field="files",embedded_manifest=None,
        member_count=len(expected),payload_bytes=sum(row["bytes"] for row in expected.values()))))
    return catalog

class SelectiveRestorationTests(unittest.TestCase):
    def test_profile_dependency_and_order(self):
        self.assertEqual(subject.profiles(["user-views","core","disjoint"]),
                         ["core","views","disjoint","user-views"])
        self.assertEqual(subject.profiles(["kernel"]),["kernel"])
        for requested in ([],["unknown"],["views","views"],[True]):
            with self.subTest(requested=requested),self.assertRaises(AssertionError):
                subject.profiles(requested)

    def test_real_full_capsule_admission_reads_unselected_members(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)
            expected={"selected/compiler":identity(b"binary"),"unselected/report":identity(b"old")}
            entries=[("selected/compiler",b"binary",tarfile.REGTYPE,0o644),
                     ("unselected/report",b"new",tarfile.REGTYPE,0o644)]
            catalog=capsule(root,entries,expected)
            with self.assertRaises(AssertionError):
                subject.admit_capsules(catalog,{"fixture"},checkout=root)
            self.assertEqual(set(p.name for p in root.iterdir()),{"fixture.tar.xz","manifest.json"})

    def test_real_valid_archive_has_exact_member_inventory(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name);expected={"a":identity(b"one"),"b":identity(b"two",0o755)}
            catalog=capsule(root,[("a",b"one",tarfile.REGTYPE,0o644),
                                  ("b",b"two",tarfile.REGTYPE,0o755)],expected)
            observed=subject.admit_capsules(catalog,{"fixture"},checkout=root)
            self.assertEqual(observed["fixture"]["members"],expected)
            self.assertEqual(observed["fixture"]["payload_bytes"],6)

    def test_duplicate_link_traversal_and_mode_are_refused(self):
        cases=[
            ([("a",b"x",tarfile.REGTYPE,0o644),("a",b"x",tarfile.REGTYPE,0o644)],{"a":identity(b"x")}),
            ([("a",b"",tarfile.SYMTYPE,0o644)],{"a":identity(b"")}),
            ([("../outside",b"x",tarfile.REGTYPE,0o644)],{"../outside":identity(b"x")}),
            ([("a",b"x",tarfile.REGTYPE,0o600)],{"a":identity(b"x")}),
        ]
        for entries,expected in cases:
            with self.subTest(entries=entries),tempfile.TemporaryDirectory() as name:
                root=Path(name);catalog=capsule(root,entries,expected)
                with self.assertRaises(AssertionError):
                    subject.admit_capsules(catalog,{"fixture"},checkout=root)
                self.assertFalse((root/"outside").exists())

    def test_archive_identity_is_checked_before_payload_admission(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name);catalog=capsule(root,[("a",b"x",tarfile.REGTYPE,0o644)],{"a":identity(b"x")})
            path=root/"fixture.tar.xz";raw=bytearray(path.read_bytes());raw[-1]^=1;path.write_bytes(raw)
            with self.assertRaises(AssertionError):
                subject.admit_capsules(catalog,{"fixture"},checkout=root)

    def test_selection_is_bounded_and_checks_counts_and_compiler_pin(self):
        rows={"d/compiler":identity(b"bin",0o755),"d/report.json":identity(b"{}"),
              "other/unselected":identity(b"kept")}
        profile=dict(capsule="fixture",source_prefix="d/",required_files=["compiler","report.json"],
                     output_directory="profiles/disjoint",files=2,payload_bytes=5,
                     compiler="compiler",compiler_sha256=rows["d/compiler"]["sha256"])
        catalog=dict(profiles=dict(disjoint=profile))
        capsules=dict(fixture=dict(members=rows))
        selected=subject.select_inventory(catalog,["disjoint"],capsules,None)
        self.assertEqual(set(selected),{"profiles/disjoint/compiler","profiles/disjoint/report.json"})
        for change in (dict(files=3),dict(payload_bytes=6),dict(compiler_sha256="0"*64),
                       dict(required_files=["../compiler","report.json"])):
            altered=copy.deepcopy(catalog);altered["profiles"]["disjoint"].update(change)
            with self.subTest(change=change),self.assertRaises(AssertionError):
                subject.select_inventory(altered,["disjoint"],capsules,None)

if __name__=="__main__":
    unittest.main()

