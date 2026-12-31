#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real transport/archive regressions; no kernel, compiler, native or guest credit."""
from __future__ import annotations
import copy
import hashlib
import importlib.util
import io
import json
import lzma
import os
from pathlib import Path
import stat
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "runtime105_checkpoint", ROOT / "tools/restore_hia_runtime105_checkpoint_v1.py")
restore = importlib.util.module_from_spec(spec)
spec.loader.exec_module(restore)
REJECTIONS = (AssertionError, ValueError, KeyError, TypeError, OSError, EOFError,
              tarfile.TarError, lzma.LZMAError)


def packed(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def duplicate(raw):
    data = json.loads(raw)
    key = next(iter(data))
    return raw.rstrip()[:-1] + b", " + json.dumps(key).encode() + b": " + \
        json.dumps(data[key]).encode() + b"}\n"


class Checkpoint:
    def __init__(self, root, large=False):
        self.root = root
        root.mkdir()
        self.metadata = root / "metadata"
        self.download = root / "download"
        self.metadata.mkdir()
        self.download.mkdir()
        self.run_id = 741852
        self.head = "a" * 40
        self.run = dict(id=self.run_id, run_attempt=3, head_sha=self.head,
                        status="completed", conclusion="success", head_branch="main",
                        path=restore.WORKFLOW, event="workflow_dispatch",
                        repository=dict(full_name=restore.REPOSITORY),
                        head_repository=dict(full_name=restore.REPOSITORY))
        self.artifact = dict(id=998877, name=f"production-kernel-entry-v3-qualified-checkpoint-{self.run_id}-3",
                             expired=False, size_in_bytes=65536,
                             workflow_run=dict(id=self.run_id, head_sha=self.head))
        self.artifacts = dict(total_count=1, artifacts=[self.artifact])
        self.selected = restore.select(self.run_id, self.run, self.artifacts)
        self.destination = root / self.selected["original_root_name"]
        self.output = root / "restoration"
        self.archive = self.download / self.selected["archive_name"]
        self.index_path = self.archive.with_name(self.archive.name + ".index.json")
        workflow = b"name: original runtime105 workflow\n"
        context = dict(schema="heptakernel.production-entry-ci-context.v3", source_commit=self.head,
                       github=dict(GITHUB_SHA=self.head, GITHUB_RUN_ID=str(self.run_id),
                                   GITHUB_RUN_ATTEMPT="3", GITHUB_EVENT_NAME=self.run["event"]),
                       workflow=dict(path="/original/source/" + restore.WORKFLOW,
                                     bytes=len(workflow), sha256=digest(workflow)))
        self.files = {"context.json": packed(context), "workflow-source.yml": workflow,
                      "payload.bin": bytes(range(256)) * (4097 if large else 4) + b"tail",
                      "bin/probe": b"#!/bin/sh\nexit 0\n",
                      "long/" + "a" * 70 + "/" + "b" * 65 + "/evidence.txt": b"long PAX path\n",
                      "zz-last.bin": b"last actual member\n"}
        for name in restore.CAPTURE_FIELDS:
            if name != "context.json":
                self.files[name] = packed(dict(output=str(self.destination / Path(name).parent),
                                               transport_fixture_only=True))
        entry = dict(schema="heptakernel.production-kernel-entry.v3", status="BUILT",
                     mode="fresh", native_objects=105, output=str(self.destination / "entry"))
        self.files["entry/report.json"] = packed(entry)
        self.refresh_composition()
        self.modes = {name: 0o640 for name in self.files}
        self.modes["context.json"] = 0o600
        self.modes["bin/probe"] = 0o751
        self.write_metadata()
        self.rebuild()

    def refresh_composition(self):
        name = "entry/runtime105/report.json"
        entry = json.loads(self.files["entry/report.json"])
        entry["composition_report"] = dict(path=str(self.destination / name),
                                            bytes=len(self.files[name]), sha256=digest(self.files[name]))
        self.files["entry/report.json"] = packed(entry)

    def write_metadata(self):
        for name, data in (("run.json", self.run), ("artifacts.json", self.artifacts),
                           ("report.json", self.selected)):
            (self.metadata / name).write_bytes(packed(data))

    def rows(self):
        rows = {}
        for name, raw in self.files.items():
            rows[name] = dict(kind="file", mode=self.modes[name], bytes=len(raw), sha256=digest(raw))
            for parent in Path(name).parents:
                if str(parent) != ".":
                    rows[parent.as_posix()] = dict(kind="directory", mode=0o750)
        return dict(sorted(rows.items()))

    def tar_bytes(self, *, omit=(), repeat=(), extra=(), transform=None):
        target = io.BytesIO()
        with tarfile.open(fileobj=target, mode="w:", format=tarfile.PAX_FORMAT) as archive:
            for name, row in self.rows().items():
                if name in omit:
                    continue
                info = tarfile.TarInfo(name)
                info.mode = row["mode"]
                info.mtime = 0
                if row["kind"] == "directory":
                    info.type = tarfile.DIRTYPE
                    raw = b""
                else:
                    info.type = tarfile.REGTYPE
                    raw = self.files[name]
                    info.size = len(raw)
                if transform:
                    transform(info)
                archive.addfile(info, io.BytesIO(raw) if info.isreg() else None)
                if name in repeat:
                    archive.addfile(info, io.BytesIO(raw) if info.isreg() else None)
            for info, raw in extra:
                archive.addfile(info, io.BytesIO(raw) if info.isreg() else None)
        return target.getvalue()

    def install_archive(self, compressed):
        self.archive.write_bytes(compressed)
        self.index = dict(schema="heptakernel.production-entry-ci-archive.v3",
                          status="ARCHIVE_READBACK_PASS", archive_phase="qualified-checkpoint",
                          archive=self.archive.name, bytes=len(compressed), sha256=digest(compressed),
                          root_mode=0o700, members=len(self.rows()), files=self.rows())
        self.write_index()

    def rebuild(self, **changes):
        self.install_archive(lzma.compress(self.tar_bytes(**changes), format=lzma.FORMAT_XZ, preset=0))

    def write_index(self):
        self.index_path.write_bytes(packed(self.index))

    def change_json(self, name, mutate):
        value = json.loads(self.files[name])
        mutate(value)
        self.files[name] = packed(value)
        if name == "entry/runtime105/report.json":
            self.refresh_composition()
        self.rebuild()

    def run_restore(self, **overrides):
        args = dict(metadata=self.metadata, download=self.download,
                    destination=self.destination, output=self.output)
        args.update(overrides)
        return restore.restore(**args)


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-checkpoint-test-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name).resolve()
        self.serial = 0

    def fresh(self, large=False):
        self.serial += 1
        return Checkpoint(self.base / str(self.serial), large)

    def reject(self, fixture, **overrides):
        with self.assertRaises(REJECTIONS):
            fixture.run_restore(**overrides)
        self.assertFalse(os.path.lexists(fixture.destination), "invalid input published destination")
        self.assertFalse(os.path.lexists(fixture.output), "invalid input published result")

    def test_exact_selection_is_transport_only(self):
        fixture = self.fresh()
        for event in ("workflow_dispatch", "push"):
            fixture.run["event"] = event
            result = restore.select(fixture.run_id, fixture.run, fixture.artifacts)
            self.assertEqual(result["artifact_id"], fixture.artifact["id"])
            self.assertEqual(result["source_commit"], fixture.head)
            self.assertEqual(result["full_linux_acceptance"], "HOLD")
            self.assertFalse(result["runtime_qualified"])
            self.assertEqual(result["new_guest_executions"], 0)

    def test_unsuccessful_foreign_or_unfinished_runs_refused(self):
        fixture = self.fresh()
        cases = {"status": ["queued", "in_progress"], "conclusion": ["failure", "cancelled", None],
                 "path": [".github/workflows/other.yml"], "head_branch": ["feature"],
                 "event": ["pull_request", "workflow_run"], "head_sha": ["b" * 39, "Z" * 40],
                 "run_attempt": [0, -1, True], "id": [True, fixture.run_id + 1],
                 "repository": [dict(full_name="fork/HeptaKernel")],
                 "head_repository": [dict(full_name="fork/HeptaKernel")]}
        for key, values in cases.items():
            for value in values:
                with self.subTest(field=key, value=value):
                    run = copy.deepcopy(fixture.run)
                    run[key] = value
                    with self.assertRaises(REJECTIONS):
                        restore.select(fixture.run_id, run, fixture.artifacts)
        for run_id in (0, -1, True, str(fixture.run_id)):
            with self.subTest(run_id=run_id), self.assertRaises(REJECTIONS):
                restore.select(run_id, fixture.run, fixture.artifacts)

    def test_wrong_artifact_identity_expiry_and_size_refused(self):
        fixture = self.fresh()
        cases = {"id": [0, True], "expired": [True, 0],
                 "name": ["another-artifact", fixture.artifact["name"][:-1] + "2"],
                 "size_in_bytes": [0, True, restore.MAX_ARCHIVE_BYTES + restore.MAX_INDEX_BYTES + 1],
                 "workflow_run": [dict(id=fixture.run_id + 1, head_sha=fixture.head),
                                  dict(id=fixture.run_id, head_sha="b" * 40)]}
        for key, values in cases.items():
            for value in values:
                with self.subTest(field=key, value=value):
                    artifacts = copy.deepcopy(fixture.artifacts)
                    artifacts["artifacts"][0][key] = value
                    with self.assertRaises(REJECTIONS):
                        restore.select(fixture.run_id, fixture.run, artifacts)

    def test_duplicate_missing_and_incomplete_artifact_pages_refused(self):
        fixture = self.fresh()
        duplicate_name = copy.deepcopy(fixture.artifact)
        duplicate_name["id"] += 1
        duplicate_id = copy.deepcopy(fixture.artifact)
        duplicate_id["name"] = "different-name-same-id"
        cases = [
            dict(total_count=2, artifacts=[fixture.artifact, duplicate_name]),
            dict(total_count=2, artifacts=[fixture.artifact, duplicate_id]),
            dict(total_count=0, artifacts=[]),
            dict(total_count=2, artifacts=[fixture.artifact]),
            dict(total_count=True, artifacts=[fixture.artifact]),
            dict(total_count=101, artifacts=[dict(fixture.artifact, id=i + 1) for i in range(101)]),
        ]
        for artifacts in cases:
            with self.subTest(total=artifacts["total_count"]), self.assertRaises(REJECTIONS):
                restore.select(fixture.run_id, fixture.run, artifacts)

    def test_collect_refuses_before_any_output_on_failed_run(self):
        fixture = self.fresh()
        fixture.run["conclusion"] = "failure"
        output = fixture.root / "collected"
        with mock.patch.dict(os.environ, {"GITHUB_REPOSITORY": restore.REPOSITORY,
                                          "GITHUB_TOKEN": "test-placeholder-no-network"}):
            with mock.patch.object(restore, "github_json",
                                   side_effect=[fixture.run, fixture.artifacts]) as request:
                with self.assertRaises(REJECTIONS):
                    restore.collect(fixture.run_id, output)
        self.assertEqual(request.call_count, 2)
        self.assertFalse(output.exists())

    def test_real_roundtrip_preserves_chunked_bytes_modes_and_original_paths(self):
        fixture = self.fresh(large=True)
        self.assertGreater(len(fixture.files["payload.bin"]), restore.CHUNK)
        old_umask = os.umask(0o077)
        try:
            result = fixture.run_restore()
        finally:
            os.umask(old_umask)
        self.assertEqual(result["status"], "RESTORED")
        self.assertFalse(result["runtime_qualified"])
        self.assertFalse(result["original_reports_rewritten"])
        self.assertEqual(result["new_guest_executions"], 0)
        self.assertEqual(result["full_linux_acceptance"], "HOLD")
        self.assertTrue(result["complete_xz_stream_and_tar_end_reverified"])
        self.assertTrue(result["archive_metadata_validated_before_publication"])
        self.assertEqual(stat.S_IMODE(fixture.destination.stat().st_mode), 0o700)
        for name, row in fixture.rows().items():
            path = fixture.destination / name
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), row["mode"], name)
            if row["kind"] == "file":
                self.assertEqual(path.read_bytes(), fixture.files[name], name)
        self.assertEqual(json.loads((fixture.output / "report.json").read_bytes()), result)
        for name in restore.CAPTURE_FIELDS:
            if name != "context.json":
                self.assertEqual(json.loads((fixture.destination / name).read_bytes())["output"],
                                 str(fixture.destination / Path(name).parent))

    def test_saved_selection_identity_tampering_refused(self):
        cases = {"artifact_id": 1122, "source_commit": "b" * 40, "run_attempt": 4,
                 "archive_name": "foreign.tar.xz"}
        for key, value in cases.items():
            with self.subTest(field=key):
                fixture = self.fresh()
                fixture.selected[key] = value
                fixture.write_metadata()
                self.reject(fixture)

    def test_duplicate_json_metadata_and_index_refused(self):
        for name in ("run.json", "artifacts.json", "report.json", "index"):
            with self.subTest(file=name):
                fixture = self.fresh()
                path = fixture.index_path if name == "index" else fixture.metadata / name
                path.write_bytes(duplicate(path.read_bytes()))
                self.reject(fixture)

    def test_duplicate_and_nonfinite_archived_json_refused_before_writes(self):
        for name in restore.CAPTURE_FIELDS:
            with self.subTest(duplicate=name):
                fixture = self.fresh()
                fixture.files[name] = duplicate(fixture.files[name])
                if name == "entry/runtime105/report.json":
                    fixture.refresh_composition()
                fixture.rebuild()
                self.reject(fixture)
        for constant in ("NaN", "Infinity", "-Infinity", "1e9999"):
            with self.subTest(nonfinite=constant):
                fixture = self.fresh()
                raw = fixture.files["context.json"].rstrip()
                fixture.files["context.json"] = raw[:-1] + b', "extra": ' + constant.encode() + b"}"
                fixture.rebuild()
                self.reject(fixture)

    def test_archived_context_identity_refused_before_writes(self):
        mutations = [
            lambda x: x.update(schema="wrong"),
            lambda x: x.update(source_commit="b" * 40),
            lambda x: x["github"].update(GITHUB_SHA="b" * 40),
            lambda x: x["github"].update(GITHUB_EVENT_NAME="push"),
            lambda x: x["github"].update(GITHUB_RUN_ID="1"),
            lambda x: x["github"].update(GITHUB_RUN_ATTEMPT="2"),
            lambda x: x["workflow"].update(path="/elsewhere/other.yml"),
            lambda x: x["workflow"].update(path="/original/../source/" + restore.WORKFLOW),
            lambda x: x["workflow"].update(bytes=x["workflow"]["bytes"] + 1),
            lambda x: x["workflow"].update(sha256="b" * 64),
        ]
        for number, mutation in enumerate(mutations):
            with self.subTest(mutation=number):
                fixture = self.fresh()
                fixture.change_json("context.json", mutation)
                self.reject(fixture)

    def test_every_original_report_absolute_path_is_preserved(self):
        for name in restore.CAPTURE_FIELDS:
            if name == "context.json":
                continue
            with self.subTest(report=name):
                fixture = self.fresh()
                fixture.change_json(name, lambda x: x.update(output="/different/original/path"))
                self.reject(fixture)

    def test_entry_and_composition_receipt_identity_refused_before_writes(self):
        mutations = [
            lambda x: x.update(schema="wrong"),
            lambda x: x.update(status="HOLD"),
            lambda x: x.update(mode="resume"),
            lambda x: x.update(native_objects=104),
            lambda x: x["composition_report"].update(path="/foreign/report.json"),
            lambda x: x["composition_report"].update(bytes=1),
            lambda x: x["composition_report"].update(sha256="b" * 64),
        ]
        for number, mutation in enumerate(mutations):
            with self.subTest(mutation=number):
                fixture = self.fresh()
                fixture.change_json("entry/report.json", mutation)
                self.reject(fixture)

    def test_invalid_index_fields_modes_and_required_members_refused(self):
        cases = {"schema": "wrong", "status": "HOLD", "archive_phase": "draft",
                 "archive": "foreign.tar.xz", "sha256": "b" * 64, "bytes": 1,
                 "members": 1, "root_mode": 0o755}
        for key, value in cases.items():
            with self.subTest(field=key):
                fixture = self.fresh()
                fixture.index[key] = value
                fixture.write_index()
                self.reject(fixture)
        for mode in (-1, True, 0o4755):
            with self.subTest(mode=mode):
                fixture = self.fresh()
                fixture.index["files"]["payload.bin"]["mode"] = mode
                fixture.write_index()
                self.reject(fixture)
        for missing in (*restore.CAPTURE_FIELDS, "workflow-source.yml", "entry"):
            with self.subTest(missing=missing):
                fixture = self.fresh()
                del fixture.index["files"][missing]
                fixture.index["members"] -= 1
                fixture.write_index()
                self.reject(fixture)

    def test_missing_duplicate_extra_and_wrong_mode_tar_members_refused(self):
        extra = tarfile.TarInfo("unexpected-file")
        extra.size = 1
        cases = [dict(omit=("payload.bin",)), dict(repeat=("payload.bin",)),
                 dict(extra=((extra, b"x"),)),
                 dict(transform=lambda info: setattr(info, "mode", 0o777))]
        for number, changes in enumerate(cases):
            with self.subTest(mutation=number):
                fixture = self.fresh()
                fixture.rebuild(**changes)
                self.reject(fixture)

    def test_tar_links_devices_fifo_and_sparse_members_refused(self):
        kinds = (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE,
                 tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.GNUTYPE_SPARSE)
        for kind in kinds:
            with self.subTest(kind=kind):
                fixture = self.fresh()
                def transform(info):
                    if info.name == "payload.bin":
                        info.type = kind
                        info.size = 0
                        if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                            info.linkname = "../outside"
                fixture.rebuild(transform=transform)
                self.reject(fixture)
                self.assertFalse((fixture.root / "outside").exists())

    def test_unsafe_index_paths_refused_before_writes(self):
        names = ("../escape", "/absolute", "a/../escape", "a//b", "./b",
                 "a\\b", "a\0b", "a/./b", "a/", ".", "..", "a" * 256)
        for name in names:
            with self.subTest(path=repr(name)):
                fixture = self.fresh()
                fixture.index["files"][name] = dict(kind="file", mode=0o600, bytes=0,
                                                   sha256=digest(b""))
                fixture.index["members"] += 1
                fixture.write_index()
                self.reject(fixture)

    def test_pax_path_link_and_oversized_metadata_refused(self):
        cases = ({"path": "../escape"}, {"linkpath": "../escape"},
                 {"comment": "x" * (restore.CHUNK + 1)})
        for headers in cases:
            with self.subTest(headers=next(iter(headers))):
                fixture = self.fresh()
                def transform(info):
                    if info.name == "payload.bin":
                        info.pax_headers = headers
                fixture.rebuild(transform=transform)
                self.reject(fixture)
                self.assertFalse((fixture.root / "escape").exists())

    def test_member_payload_archive_and_index_size_bounds(self):
        for field, value in (("MAX_MEMBERS", 1), ("MAX_PAYLOAD_BYTES", 8),
                             ("MAX_ARCHIVE_BYTES", 32), ("MAX_INDEX_BYTES", 16)):
            with self.subTest(bound=field):
                fixture = self.fresh()
                with mock.patch.object(restore, field, value):
                    self.reject(fixture)
        fixture = self.fresh()
        fixture.index["files"]["payload.bin"]["bytes"] = restore.MAX_PAYLOAD_BYTES + 1
        fixture.write_index()
        self.reject(fixture)

    def test_changed_or_truncated_member_payload_refused(self):
        for change in ("corrupt", "truncate"):
            with self.subTest(change=change):
                fixture = self.fresh()
                plain = bytearray(fixture.tar_bytes())
                with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as archive:
                    member = archive.getmember("zz-last.bin")
                if change == "corrupt":
                    plain[member.offset_data] ^= 1
                else:
                    plain = plain[:member.offset_data + member.size - 1]
                fixture.install_archive(lzma.compress(bytes(plain), preset=0))
                self.reject(fixture)

    def test_truncated_corrupt_or_appended_xz_stream_refused(self):
        for change in ("one-byte", "footer", "crc", "suffix", "second-stream"):
            with self.subTest(change=change):
                fixture = self.fresh()
                raw = fixture.archive.read_bytes()
                if change == "one-byte":
                    raw = raw[:-1]
                elif change == "footer":
                    raw = raw[:-8]
                elif change == "crc":
                    data = bytearray(raw)
                    data[-8] ^= 1
                    raw = bytes(data)
                elif change == "suffix":
                    raw += b"unexpected suffix"
                else:
                    raw += lzma.compress(b"second stream")
                fixture.install_archive(raw)
                self.reject(fixture)

    def test_missing_tar_end_marker_invalid_header_and_hidden_tar_refused(self):
        for change in ("missing", "invalid-header", "hidden-archive", "one-marker"):
            with self.subTest(change=change):
                fixture = self.fresh()
                raw = fixture.tar_bytes()
                with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
                    last = archive.getmembers()[-1]
                    end = last.offset_data + ((last.size + 511) // 512) * 512
                if change == "missing":
                    raw = raw[:end]
                elif change == "one-marker":
                    raw = raw[:end] + bytes(512)
                elif change == "invalid-header":
                    raw = raw[:end] + b"X" * 512 + raw[end + 512:]
                else:
                    raw += fixture.tar_bytes()
                fixture.install_archive(lzma.compress(raw, preset=0))
                self.reject(fixture)

    def test_existing_output_or_destination_preserves_existing_content(self):
        for kind in ("destination", "output"):
            with self.subTest(root=kind):
                fixture = self.fresh()
                target = getattr(fixture, kind)
                target.mkdir()
                marker = target / "must-remain.txt"
                marker.write_bytes(b"existing user data\n")
                with self.assertRaises(REJECTIONS):
                    fixture.run_restore()
                self.assertEqual(marker.read_bytes(), b"existing user data\n")
                other = fixture.output if kind == "destination" else fixture.destination
                self.assertFalse(other.exists())

    def test_symlink_and_hardlink_inputs_refused(self):
        for link_type in ("symbolic", "hard"):
            for name in ("archive", "index_path", "metadata"):
                with self.subTest(kind=link_type, file=name):
                    fixture = self.fresh()
                    path = fixture.metadata / "report.json" if name == "metadata" else getattr(fixture, name)
                    original = fixture.root / ("original-" + path.name)
                    path.rename(original)
                    if link_type == "symbolic":
                        path.symlink_to(original)
                    else:
                        os.link(original, path)
                    self.reject(fixture)

    def test_dangling_output_symlinks_refused_without_creating_targets(self):
        for kind in ("destination", "output"):
            with self.subTest(root=kind):
                fixture = self.fresh()
                target = fixture.root / "outside-target"
                getattr(fixture, kind).symlink_to(target)
                with self.assertRaises(REJECTIONS):
                    fixture.run_restore()
                self.assertFalse(target.exists())
                self.assertTrue(getattr(fixture, kind).is_symlink())
                other = fixture.output if kind == "destination" else fixture.destination
                self.assertFalse(os.path.lexists(other))

    def test_symlink_parent_and_overlapping_roots_refused(self):
        fixture = self.fresh()
        link = fixture.root / "alias"
        link.symlink_to(fixture.root, target_is_directory=True)
        self.reject(fixture, output=link / "result")
        for parent_name in ("metadata", "download"):
            with self.subTest(parent=parent_name):
                fixture = self.fresh()
                self.reject(fixture, output=getattr(fixture, parent_name) / "result")
        fixture = self.fresh()
        forbidden = ROOT / ("restore-test-never-created-" + str(os.getpid()))
        self.reject(fixture, output=forbidden)
        self.assertFalse(forbidden.exists())
        fixture = self.fresh()
        nested = fixture.metadata / "nested-download"
        fixture.download.rename(nested)
        fixture.download = nested
        fixture.archive = nested / fixture.archive.name
        fixture.index_path = nested / fixture.index_path.name
        self.reject(fixture)
        fixture = self.fresh()
        self.reject(fixture, destination=fixture.metadata / fixture.destination.name)

    def test_extra_download_member_and_wrong_root_name_refused(self):
        fixture = self.fresh()
        (fixture.download / "unindexed.txt").write_bytes(b"extra")
        self.reject(fixture)
        fixture = self.fresh()
        wrong = fixture.root / "wrong-original-root"
        self.reject(fixture, destination=wrong)
        self.assertFalse(wrong.exists())

    def test_identity_mutation_after_preflight_refused_before_writes(self):
        fixture = self.fresh()
        original = restore.visit_archive
        def changed(*args, **kwargs):
            result = original(*args, **kwargs)
            if kwargs.get("captured") is not None:
                with fixture.archive.open("ab") as stream:
                    stream.write(b"changed after preflight")
            return result
        with mock.patch.object(restore, "visit_archive", side_effect=changed):
            self.reject(fixture)

    def test_post_write_identity_failure_never_publishes_success(self):
        fixture = self.fresh()
        original = restore.tree_snapshot
        def changed(*args, **kwargs):
            original(*args, **kwargs)
            with fixture.archive.open("ab") as stream:
                stream.write(b"changed after restoration")
        with mock.patch.object(restore, "tree_snapshot", side_effect=changed):
            with self.assertRaises(REJECTIONS):
                fixture.run_restore()
        self.assertTrue(fixture.destination.is_dir())
        self.assertFalse(fixture.output.exists())
        self.assertFalse((fixture.output / "report.json").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
