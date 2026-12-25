#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject damaged portable bitmap archives without executing native subjects.

Controls use a small virtual subset of actual retained observations and journals.
The complete original streams are replayed separately by the archive CLI.
"""
from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
import copy
import gzip
import io
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import verify_linux_bitmap_shared_archive as archive

native = archive.native
VIRTUAL = Path("/__heptakernel_bitmap_shared_archive_controls__")


def encoded(value):
    return (json.dumps(value, sort_keys=True, allow_nan=False) + "\n").encode()


class RetainedFixture:
    """Only copied in memory; original compressed files and reports stay intact."""

    def __init__(self):
        self.manifest = archive.strict_json((archive.DEFAULT / "raw-manifest.json").read_bytes())
        self.manifest["verifier"] = archive.digest(Path(archive.__file__).read_bytes())
        self.payloads, self.rows, self.read_counts = {}, {}, Counter()
        self.manifest_raw = None
        self.alignments = (0, 1)
        with native.no_execution():
            for name in archive.COMPONENTS:
                subject = native.component(name)
                cases = native.validate_cases(subject)
                selected = [next(index for index, case in enumerate(cases)
                                 if case["entry"] == export["name"] and
                                 any(isinstance(arg, (bytes, bytearray)) and len(arg) >= 8 for arg in case["args"]))
                            for export in subject["exports"]]
                self.rows[name] = [cases[index] for index in selected]
                positions = [alignment * len(cases) + index
                             for alignment in self.alignments for index in selected]
                component = self.manifest["components"][name]
                report = archive.strict_json((archive.DEFAULT / component["host_report"]["path"]).read_bytes())
                self.payloads[VIRTUAL / component["host_report"]["path"]] = encoded(report)
                for kind in ("observations", "journal"):
                    entry = component[kind]
                    compressed = (archive.DEFAULT / entry["path"]).read_bytes()
                    assert archive.digest(compressed) == entry["compressed"]
                    wanted = positions if kind == "observations" else [i for at in positions for i in (2 * at, 2 * at + 1)]
                    selected_lines = {}
                    with gzip.GzipFile(fileobj=io.BytesIO(compressed), mode="rb") as stream:
                        for index, line in enumerate(stream):
                            if index in wanted:
                                selected_lines[index] = line
                            if index >= max(wanted):
                                break
                    assert set(selected_lines) == set(wanted)
                    self.replace_stream(name, kind, b"".join(selected_lines[index] for index in wanted))
                observations = self.stream_rows(name, "observations")
                counts, compared = Counter(), 0
                for observed, (alignment, case) in zip(observations,
                        ((a, c) for a in self.alignments for c in self.rows[name]), strict=True):
                    compared += native.validate_observation(case, alignment, observed, subject)
                    counts[case["entry"]] += 1
                self.change_report(name, alignments=list(self.alignments), case_count=len(selected),
                                   completed_calls=len(observations), calls_by_export=dict(counts),
                                   complete_root_and_guard_bytes_compared=compared)

    def clone(self):
        return copy.deepcopy(self)

    def report(self, name):
        path = VIRTUAL / self.manifest["components"][name]["host_report"]["path"]
        return archive.strict_json(self.payloads[path])

    def set_report(self, name, report):
        entry = self.manifest["components"][name]["host_report"]
        self.payloads[VIRTUAL / entry["path"]] = encoded(report)
        entry["identity"] = archive.digest(self.payloads[VIRTUAL / entry["path"]])

    def change_report(self, name, **changes):
        report = self.report(name)
        report.update(changes)
        self.set_report(name, report)

    def stream_bytes(self, name, kind):
        entry = self.manifest["components"][name][kind]
        return gzip.decompress(self.payloads[VIRTUAL / entry["path"]])

    def stream_rows(self, name, kind):
        return [archive.strict_json(line) for line in self.stream_bytes(name, kind).splitlines()]

    def replace_stream(self, name, kind, raw, *, compressed=None):
        entry = self.manifest["components"][name][kind]
        compressed = gzip.compress(raw, mtime=0) if compressed is None else compressed
        self.payloads[VIRTUAL / entry["path"]] = compressed
        entry.update(compressed=archive.digest(compressed), raw=archive.digest(raw), lines=raw.count(b"\n"))
        report = self.report(name)
        report["artifact_files"][kind + ".jsonl"].update(archive.digest(raw))
        self.set_report(name, report)

    @contextmanager
    def reading(self):
        original = Path.read_bytes

        def read(path):
            if path == VIRTUAL / "raw-manifest.json":
                return self.manifest_raw if self.manifest_raw is not None else encoded(self.manifest)
            if path in self.payloads:
                self.read_counts[path] += 1
                return self.payloads[path]
            if path.is_relative_to(VIRTUAL):
                raise FileNotFoundError("Unknown virtual archive member: " + str(path))
            return original(path)

        with mock.patch.object(Path, "read_bytes", read), \
             mock.patch.object(native, "validate_cases", side_effect=lambda subject: self.rows[subject["name"]]), \
             mock.patch.object(native, "campaign_alignments", return_value=self.alignments), \
             mock.patch.object(native, "loaded_exports", side_effect=AssertionError("Unexpected native load")), \
             mock.patch.object(native, "run_host", side_effect=AssertionError("Unexpected native campaign")), \
             native.no_execution():
            yield


class PortableArchiveControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = RetainedFixture()

    def refused(self, fixture):
        with fixture.reading(), self.assertRaises((AssertionError, EOFError, OSError, ValueError)):
            archive.verify(VIRTUAL)

    def test_valid_retained_subset_and_single_read_of_each_compressed_stream(self):
        fixture = self.fixture.clone()
        with fixture.reading():
            result = archive.verify(VIRTUAL)
        self.assertEqual(result["status"], "PASS")
        self.assertTrue(result["complete_source_inventory"])
        self.assertEqual(result["source_files"], len(fixture.manifest["source_inputs"]))
        self.assertEqual(sum(row["rechecked_calls"] for row in result["components"].values()), 8)
        for key in ("new_compilers", "new_decoders", "new_library_loads", "new_subject_calls", "new_guests"):
            self.assertEqual(result[key], 0)
        self.assertEqual(list(fixture.read_counts.values()), [1] * 6)

    def test_inventory_is_the_complete_unchanged_two_component_union(self):
        with native.no_execution():
            expected = {path.relative_to(ROOT).as_posix() for name in archive.COMPONENTS
                        for path in native.source_paths(native.component(name))}
        self.assertEqual(set(self.fixture.manifest["source_inputs"]), expected)
        self.assertEqual(len(expected), 183)

    def test_missing_empty_and_foreign_source_inventories_are_refused(self):
        for name in ("src/linux_bitmap_pos_to_ord_v1.hepta", "tests/linux_bitmap_replace_native_cases.py",
                     "tests/linux_time64_native.py", "tests/linux_reference/bitmap_replace_locked/lib/bitmap.c", None):
            fixture = self.fixture.clone()
            if name is None:
                fixture.manifest["source_inputs"] = {}
            else:
                del fixture.manifest["source_inputs"][name]
            with self.subTest(omitted=name):
                self.refused(fixture)
        fixture = self.fixture.clone()
        foreign = "tools/verify_linux_bitmap_shared_archive.py"
        fixture.manifest["source_inputs"][foreign] = archive.digest((ROOT / foreign).read_bytes())
        self.refused(fixture)

    def test_source_bytes_and_verifier_identity_are_checked(self):
        for target in ("source", "verifier"):
            fixture = self.fixture.clone()
            row = fixture.manifest["verifier"] if target == "verifier" else next(iter(fixture.manifest["source_inputs"].values()))
            row["sha256"] = "0" * 64
            with self.subTest(target=target):
                self.refused(fixture)

    def test_manifest_record_inventories_are_closed(self):
        for level in ("manifest", "component", "stream", "identity"):
            fixture = self.fixture.clone()
            selected = {"manifest": fixture.manifest,
                        "component": fixture.manifest["components"][archive.COMPONENTS[0]],
                        "stream": fixture.manifest["components"][archive.COMPONENTS[0]]["observations"],
                        "identity": fixture.manifest["verifier"]}[level]
            selected["unbound"] = True
            with self.subTest(level=level):
                self.refused(fixture)

    def test_archive_path_escape_alias_and_noncanonical_path_are_refused(self):
        for target in ("../outside", "./checkpoint/report.json", "alias"):
            fixture = self.fixture.clone()
            component = fixture.manifest["components"][archive.COMPONENTS[0]]
            component["host_report"]["path"] = component["journal"]["path"] if target == "alias" else target
            with self.subTest(path=target):
                self.refused(fixture)

    def test_boolean_and_float_manifest_or_report_counts_are_refused(self):
        name = archive.COMPONENTS[0]
        for target in ("lines", "raw-bytes", "completed", "loads", "alignments", "export-count"):
            fixture = self.fixture.clone()
            entry = fixture.manifest["components"][name]["observations"]
            report = fixture.report(name)
            if target == "lines":
                entry["lines"] = float(entry["lines"])
            elif target == "raw-bytes":
                entry["raw"]["bytes"] = float(entry["raw"]["bytes"])
            elif target == "completed":
                fixture.change_report(name, completed_calls=float(report["completed_calls"]))
            elif target == "loads":
                fixture.change_report(name, native_library_loads=True)
            elif target == "alignments":
                fixture.change_report(name, alignments=[0, True])
            else:
                counts = report["calls_by_export"]
                key = next(iter(counts))
                counts[key] = float(counts[key])
                fixture.change_report(name, calls_by_export=counts)
            with self.subTest(target=target):
                self.refused(fixture)

    def test_complete_stream_end_and_record_order_are_checked(self):
        name = archive.COMPONENTS[0]
        for kind in ("observations", "journal"):
            for change in ("missing-last", "extra-record", "reordered", "unterminated"):
                fixture = self.fixture.clone()
                raw = fixture.stream_bytes(name, kind)
                lines = raw.splitlines(keepends=True)
                if change == "missing-last":
                    changed = b"".join(lines[:-1])
                elif change == "extra-record":
                    changed = raw + lines[0]
                elif change == "reordered":
                    changed = b"".join([lines[1], lines[0], *lines[2:]])
                else:
                    changed = raw[:-1]
                fixture.replace_stream(name, kind, changed)
                with self.subTest(kind=kind, change=change):
                    self.refused(fixture)

    def test_extra_concatenated_gzip_member_is_not_ignored(self):
        name = archive.COMPONENTS[0]
        for kind in ("observations", "journal"):
            fixture = self.fixture.clone()
            entry = fixture.manifest["components"][name][kind]
            old = fixture.payloads[VIRTUAL / entry["path"]]
            raw = fixture.stream_bytes(name, kind)
            extra = raw.splitlines(keepends=True)[0]
            fixture.replace_stream(name, kind, raw + extra, compressed=old + gzip.compress(extra, mtime=0))
            with self.subTest(kind=kind):
                self.refused(fixture)

    def test_compressed_footer_and_both_content_identities_are_checked(self):
        name = archive.COMPONENTS[0]
        for change in ("truncated-footer", "compressed-sha", "raw-sha", "raw-size", "line-count"):
            fixture = self.fixture.clone()
            entry = fixture.manifest["components"][name]["observations"]
            if change == "truncated-footer":
                path = VIRTUAL / entry["path"]
                fixture.payloads[path] = fixture.payloads[path][:-4]
                entry["compressed"] = archive.digest(fixture.payloads[path])
            elif change.endswith("sha"):
                entry[change.split("-")[0]]["sha256"] = "0" * 64
            elif change == "raw-size":
                entry["raw"]["bytes"] -= 1
            else:
                entry["lines"] -= 1
            with self.subTest(change=change):
                self.refused(fixture)

    def test_boolean_journal_alignment_is_not_an_integer(self):
        fixture = self.fixture.clone()
        name = archive.COMPONENTS[0]
        rows = fixture.stream_rows(name, "journal")
        row = next(row for row in rows if row["alignment"] == 1)
        row["alignment"] = True
        fixture.replace_stream(name, "journal", b"".join(map(encoded, rows)))
        self.refused(fixture)

    def test_duplicate_json_keys_and_nonfinite_values_are_refused(self):
        name = archive.COMPONENTS[0]
        for target in ("manifest", "report", "observations", "journal", "nonfinite"):
            fixture = self.fixture.clone()
            if target == "manifest":
                fixture.manifest_raw = b'{"source_inputs":{},' + encoded(fixture.manifest)[1:]
            elif target == "report":
                entry = fixture.manifest["components"][name]["host_report"]
                path = VIRTUAL / entry["path"]
                fixture.payloads[path] = b'{"status":"FAIL",' + fixture.payloads[path][1:]
                entry["identity"] = archive.digest(fixture.payloads[path])
            elif target == "nonfinite":
                fixture.manifest_raw = b'{"unbound":NaN,' + encoded(fixture.manifest)[1:]
            else:
                raw = fixture.stream_bytes(name, target)
                fixture.replace_stream(name, target, b'{"alignment":999,' + raw[1:])
            with self.subTest(target=target):
                self.refused(fixture)

    def test_actual_results_and_complete_guards_are_rechecked(self):
        for change in ("result", "guard"):
            fixture = self.fixture.clone()
            name = archive.COMPONENTS[0]
            rows = fixture.stream_rows(name, "observations")
            if change == "result":
                rows[0]["result"] ^= 1
            else:
                root = rows[0]["roots"][0]
                raw = bytearray.fromhex(root["after_hex"])
                raw[-1] ^= 1
                root["after_hex"] = raw.hex()
            fixture.replace_stream(name, "observations", b"".join(map(encoded, rows)))
            with self.subTest(change=change):
                self.refused(fixture)


if __name__ == "__main__":
    unittest.main(verbosity=2)
