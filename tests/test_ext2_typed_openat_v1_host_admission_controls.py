#!/usr/bin/env python3
"""Pure-data controls for ordinary host evidence receipts and read bounds."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_typed_openat_v1_host_support as host

GRAPH = None


class Controls(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.output = Path(self.directory.name)
        self.addCleanup(self.directory.cleanup)
        self.loader = mock.patch.object(host.ctypes, "CDLL", side_effect=AssertionError("No native library loads"))
        self.memory = mock.patch.object(host.ctypes, "string_at", side_effect=AssertionError("No native memory reads"))
        self.loader.start()
        self.memory.start()
        self.addCleanup(self.loader.stop)
        self.addCleanup(self.memory.stop)

    def original_report(self):
        decoder = host.ExecutionAudit().decoder
        return dict(schema=host.SCHEMA, status="PASS", mode="native", calls_finalized=True,
            qualification=host.qualification(), source_inputs={},
            calls=dict(attempted=225, returned=225, entries={host.EXPORT: 225}),
            native_call_count_bounds=[225, 225], new_native_calls=225,
            library_load_attempts=1, new_library_loads=1, admitted_library_loads=1,
            new_hia_compiles=0, new_gate_calls=0, privileged_calls=0,
            guest_executions=0, default_runtime_adopted=False, full_linux_acceptance="HOLD",
            source_audit=dict(decoder=decoder, new_decoder_processes=2, project_reads=[],
                processes=[dict(phase="graph-verification", executable=decoder["path"])] * 2,
                library_events=[dict(phase="native", path="/proc/self/fd/123")]))

    def loaded_receipt(self):
        raw, parsed = host.admitted_library_bytes(GRAPH)
        text = parsed["sections"][".text"]
        base = 0x700000000000
        address = base + text["address"]
        end = (address + text["size"] + 4095) & ~4095
        exports = GRAPH["binding"]["composition"]["exports"]
        loaded = dict(path=str(self.output / "loaded-text.bin"), bytes=text["size"],
                      sha256=host.sha(text["data"]), mode=0o600)
        receipt = dict(original=host.identity(GRAPH["graph"]["linked"]["path"]),
            bound_exports=exports, called_exports=[host.EXPORT],
            loaded_text=loaded, loaded_text_after=dict(loaded, path=str(self.output / "loaded-text-after.bin")),
            required_seals=15, actual_seals=15, write_rejection_errno=1,
            complete_file_readback=True, fd_open_during_calls=True,
            complete_text_unchanged_after_calls=True, loaded_text_base=hex(address),
            load_base=hex(base), memfd_inode=123,
            function_addresses={name: hex(base + parsed["symbols"][name]["value"]) for name in exports},
            mapped_text=[f"{address:x}-{end:x} r-xp {text['offset']:08x} 00:01 123 /memfd:ext2-typed-openat-v1-host (deleted)"])
        return receipt, text["data"]

    def verify_loaded(self, receipt, text):
        with mock.patch.object(host, "read_json", return_value=receipt), mock.patch.object(host, "checked", return_value=text):
            return host.verify_loaded_binding(GRAPH, self.output)

    def test_original_full_admission_receipt(self):
        host.verify_admission(GRAPH)

    def test_missing_prelink_fields_refused(self):
        for field in ("native_gate", "input_sha256", "output_sha256", "workspace_sha256",
                      "admitted_object_sha256", "linux_memfd_seals", "immutable_link_inputs"):
            value = copy.deepcopy(GRAPH)
            del value["graph"]["prelink"][field]
            with self.subTest(field=field), self.assertRaises(AssertionError):
                host.verify_admission(value)

    def test_contradictory_prelink_fields_refused(self):
        for field, changed in (("code", 1), ("immutable_link_inputs", False), ("linux_memfd_seals", 0),
                               ("input_sha256", "0" * 64), ("workspace_sha256", "0" * 64),
                               ("order", list(range(8))), ("admitted_object_sha256", [])):
            value = copy.deepcopy(GRAPH)
            value["graph"]["prelink"][field] = changed
            with self.subTest(field=field), self.assertRaises(AssertionError):
                host.verify_admission(value)

    def test_gate_qualification_fields_required(self):
        for field in ("compiler_sha256", "lock_sha256", "object_sha256", "loaded_complete_text_unchanged"):
            value = copy.deepcopy(GRAPH)
            del value["graph"]["prelink"]["native_gate"][field]
            with self.subTest(field=field), self.assertRaises(AssertionError):
                host.verify_admission(value)

    def test_original_count_receipt(self):
        host.verify_original_report(self.original_report())

    def test_call_bounds_must_match_counters(self):
        for bounds in ([0, 0], [224, 225], [225, 226], [], None):
            report = self.original_report()
            report["native_call_count_bounds"] = bounds
            with self.subTest(bounds=bounds), self.assertRaises(AssertionError):
                host.verify_original_report(report)

    def test_valid_synthetic_mapping_receipt(self):
        receipt, text = self.loaded_receipt()
        self.assertEqual(self.verify_loaded(receipt, text), receipt)

    def test_mapping_fields_cannot_be_omitted(self):
        receipt, text = self.loaded_receipt()
        for field in ("mapped_text", "loaded_text_base", "load_base", "memfd_inode", "function_addresses"):
            changed = copy.deepcopy(receipt)
            del changed[field]
            with self.subTest(field=field), self.assertRaises((AssertionError, KeyError)):
                self.verify_loaded(changed, text)

    def test_mapping_fields_must_agree(self):
        receipt, text = self.loaded_receipt()
        for field, value in (("mapped_text", []), ("mapped_text", ["0-1 rwxp 00000000 00:00 0 /unrelated"]),
                             ("loaded_text_base", "0x0"), ("load_base", "0x0"), ("memfd_inode", 0),
                             ("function_addresses", {})):
            changed = copy.deepcopy(receipt)
            changed[field] = value
            with self.subTest(field=field), self.assertRaises((AssertionError, ValueError)):
                self.verify_loaded(changed, text)

    def test_inventory_rejects_oversized_buffer_before_read(self):
        directory = self.output / "buffers"
        directory.mkdir()
        path = directory / "oversized.xz"
        path.write_bytes(b"small fixture")
        original_stat, original_open = Path.stat, Path.open
        def size(candidate, *args, **kwargs):
            value = original_stat(candidate, *args, **kwargs)
            if candidate == path:
                return SimpleNamespace(st_mode=value.st_mode, st_size=host.MAX_BUFFER + 1048577)
            return value
        def read(candidate, *args, **kwargs):
            if candidate == path:
                raise RuntimeError("Oversized bytes must not be read")
            return original_open(candidate, *args, **kwargs)
        with mock.patch.object(Path, "stat", size), mock.patch.object(Path, "open", read):
            with self.assertRaises(AssertionError):
                host.verify_artifacts(dict(output=str(self.output), output_files={}))

    def test_recorded_oversized_length_refused_before_read(self):
        path = self.output / "bounded.bin"
        path.write_bytes(b"bounded")
        row = host.identity(path)
        row["bytes"] = host.MAX_BUFFER + 1048577
        with mock.patch.object(Path, "open", side_effect=RuntimeError("No read allowed")):
            with self.assertRaises(AssertionError):
                host.checked(row)

    def test_stream_identity_preserves_complete_digest(self):
        raw = bytes(range(251)) * 8193
        path = self.output / "stream.bin"
        path.write_bytes(raw)
        row = host.identity(path)
        self.assertEqual((row["bytes"], row["sha256"]), (len(raw), hashlib.sha256(raw).hexdigest()))
        self.assertEqual(host.checked(row), raw)
        self.assertEqual(row["mode"], stat.S_IMODE(path.stat().st_mode))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--graph-report", required=True)
    args = parser.parse_args()
    global GRAPH
    GRAPH = host.read_json(args.graph_report)
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Controls))
    print(json.dumps(dict(status="PASS" if result.wasSuccessful() else "FAIL", tests=result.testsRun,
        failures=len(result.failures), errors=len(result.errors), skipped=len(result.skipped),
        new_native_calls=0, new_library_loads=0, new_decoders=0,
        synthetic_observations_have_no_native_credit=True), sort_keys=True))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and __debug__
    raise SystemExit(main())
