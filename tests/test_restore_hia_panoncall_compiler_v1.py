#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic restoration-boundary tests; no HIA compiler or subject is executed."""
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

if sys.flags.optimize or not __debug__:
    raise SystemExit("Restoration tests require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import restore_hia_panoncall_compiler_v1 as subject


def synthetic_manifest():
    rows = []
    for index in range(subject.MEMBERS):
        name = ("released/" if index < subject.RELEASED_MEMBERS else "candidate/") + str(index)
        rows.append(dict(path=name, bytes=0, mode=0o644, sha256="0" * 64, original_path="/synthetic/" + name))
    for index, name, identity in ((0, "released/report.json", subject.ORIGINAL_REPORT_ID),
                                  (1, "released/candidate-lock.json", subject.LOCK_ID)):
        rows[index].update(identity, path=name)
    rows[2]["bytes"] = subject.RELEASED_BYTES - sum(row["bytes"] for row in rows[:2])
    rows[subject.RELEASED_MEMBERS]["bytes"] = subject.PAYLOAD_BYTES - subject.RELEASED_BYTES
    return dict(schema="heptakernel.panoncall-complete-evidence.v1", status="BYTE_AND_MODE_VERIFIED",
                archive=dict(subject.ARCHIVE_ID, path="evidence.tar.xz"),
                base_commit=subject.ORIGINAL_BASE_COMMIT, original_absolute_paths_retained=True,
                verified_members=subject.MEMBERS, members=rows)


class ManifestTests(unittest.TestCase):
    def test_complete_synthetic_inventory(self):
        inventory, selected = subject.manifest_inventory(synthetic_manifest())
        self.assertEqual((len(inventory), len(selected)), (4263, 677))
        self.assertEqual(sum(row["bytes"] for row in selected.values()), 23650073)

    def test_duplicate_json_rejected(self):
        with self.assertRaises(AssertionError):
            subject.checked_json(b'{"status":"PASS","status":"FAIL"}')

    def test_nonfinite_json_rejected(self):
        for value in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(value=value), self.assertRaises(AssertionError):
                subject.checked_json('{"value":' + value + '}')


def mutation_case(change):
    def test(self):
        manifest = synthetic_manifest()
        change(manifest)
        with self.assertRaises(AssertionError):
            subject.manifest_inventory(manifest)
    return test


MUTATIONS = {
    "unknown_manifest_field": lambda m: m.update(accepted=True),
    "false_status": lambda m: m.update(status="PASS"),
    "wrong_provenance": lambda m: m.update(base_commit="0" * 40),
    "rewritten_absolute_paths": lambda m: m.update(original_absolute_paths_retained=False),
    "wrong_archive_digest": lambda m: m["archive"].update(sha256="0" * 64),
    "bool_member_count": lambda m: m.update(verified_members=True),
    "missing_member": lambda m: m["members"].pop(),
    "duplicate_member": lambda m: m["members"][3].update(path=m["members"][2]["path"]),
    "parent_traversal": lambda m: m["members"][3].update(path="released/../escape"),
    "absolute_destination": lambda m: m["members"][3].update(path="/released/escape"),
    "bool_length": lambda m: m["members"][3].update(bytes=True),
    "setuid_mode": lambda m: m["members"][3].update(mode=0o4644),
    "invalid_digest": lambda m: m["members"][3].update(sha256="g" * 64),
    "invalid_historical_path": lambda m: m["members"][3].update(original_path="relative/path"),
    "wrong_total_payload": lambda m: m["members"][3].update(bytes=1),
    "candidate_in_released_tree": lambda m: m["members"][3].update(path="candidate/foreign"),
    "modified_release_report": lambda m: m["members"][0].update(sha256="0" * 64),
    "modified_release_lock": lambda m: m["members"][1].update(sha256="0" * 64),
    "changed_release_record_mode": lambda m: m["members"][0].update(mode=0o600),
}
for name, change in MUTATIONS.items():
    setattr(ManifestTests, "test_reject_" + name, mutation_case(change))


def tiny_archive(*, name="payload.bin", mode=0o644, raw=b"data", kind=tarfile.REGTYPE, duplicate=False):
    result = io.BytesIO()
    with tarfile.open(fileobj=result, mode="w:xz") as archive:
        member = tarfile.TarInfo(name)
        member.mode, member.size, member.type = mode, len(raw), kind
        if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
            member.linkname = "target"
        archive.addfile(member, io.BytesIO(raw))
        if duplicate:
            archive.addfile(member, io.BytesIO(raw))
    return result.getvalue()


class PayloadTests(unittest.TestCase):
    expected = {"payload.bin": dict(bytes=4, mode=0o644, sha256=subject.base.sha(b"data"))}

    def test_complete_payload(self):
        observed = list(subject.base.checked_members(tiny_archive(), self.expected, 4))
        self.assertEqual(observed, [("payload.bin", b"data", self.expected["payload.bin"])])

    def test_corrupt_payloads_rejected(self):
        changes = [dict(raw=b"DATA"), dict(mode=0o600), dict(name="foreign.bin"),
                   dict(kind=tarfile.SYMTYPE), dict(kind=tarfile.LNKTYPE), dict(duplicate=True)]
        for changed in changes:
            with self.subTest(change=changed), self.assertRaises(AssertionError):
                list(subject.base.checked_members(tiny_archive(**changed), self.expected, 4))

    def test_incomplete_inventory_rejected(self):
        expected = copy.deepcopy(self.expected)
        expected["missing.bin"] = dict(bytes=0, mode=0o644, sha256=subject.base.sha(b""))
        with self.assertRaises(AssertionError):
            list(subject.base.checked_members(tiny_archive(), expected, 4))

    def test_restored_bytes_modes_and_inventory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "payload.bin"
            path.write_bytes(b"data")
            path.chmod(0o644)
            subject.base.verify_tree(root, self.expected)
            path.write_bytes(b"DATA")
            with self.assertRaises(AssertionError):
                subject.base.verify_tree(root, self.expected)
            path.write_bytes(b"data")
            path.chmod(0o600)
            with self.assertRaises(AssertionError):
                subject.base.verify_tree(root, self.expected)
            path.chmod(0o644)
            (root / "foreign").write_bytes(b"")
            with self.assertRaises(AssertionError):
                subject.base.verify_tree(root, self.expected)

    def test_symlink_and_hardlink_inputs_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.write_bytes(b"data")
            linked = root / "linked"
            linked.symlink_to(source)
            with self.assertRaises(AssertionError):
                subject.base.read_regular(linked)
            linked.unlink()
            os.link(source, linked)
            with self.assertRaises(AssertionError):
                subject.base.read_regular(linked)


class ExecutionGuardTests(unittest.TestCase):
    def test_process_and_dynamic_load_refused_before_execution(self):
        with tempfile.TemporaryDirectory() as temporary:
            with subject.base.qualification_guard(Path(temporary)) as (events, reads):
                with self.assertRaises(AssertionError):
                    subprocess.run([sys.executable, "-c", "raise SystemExit('unreachable')"], check=True)
                with self.assertRaises(AssertionError):
                    ctypes.CDLL(None)
            self.assertEqual([row["event"] for row in events], ["subprocess.Popen", "ctypes.dlopen"])
            self.assertEqual(reads, [])

    def test_mutation_and_outside_reads_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            allowed = root / "allowed"
            allowed.mkdir()
            outside = root / "outside"
            outside.write_bytes(b"synthetic")
            with subject.base.qualification_guard(allowed) as (events, reads):
                with self.assertRaises(AssertionError):
                    (allowed / "forbidden").write_bytes(b"mutation")
                with self.assertRaises(AssertionError):
                    outside.read_bytes()
            self.assertFalse((allowed / "forbidden").exists())
            self.assertEqual(reads, [str(outside)])
            self.assertEqual(events, [])


if __name__ == "__main__":
    unittest.main()
