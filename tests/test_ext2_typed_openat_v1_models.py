#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source/model controls only. No HIA compiler, library subject, or guest."""
from __future__ import annotations
import ast
import hashlib
import inspect
import json
import sys
import unittest
from pathlib import Path

if not __debug__ or sys.flags.optimize:
    raise SystemExit("typed openat model controls require assertions")

def model_only(event, arguments):
    if event in ("subprocess.Popen", "os.system", "os.posix_spawn", "os.fork",
                 "os.forkpty", "os.exec", "ctypes.call_function"):
        raise RuntimeError("model-only execution barrier: " + event)
    # Python's ctypes module may acquire its own process handle on first import.
    # No named library/subject is admitted, and no ctypes function is called.
    if event == "ctypes.dlopen" and arguments and arguments[0] is not None:
        raise RuntimeError("model-only subject-load barrier")

sys.addaudithook(model_only)
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_typed_openat_v1_reference as model
import ext2_typed_openat_v1_cases as cases

OBSERVED = {}

class Models(unittest.TestCase):
    def assert_case(self, row):
        before = tuple(hashlib.sha256(row[key]).hexdigest()
                       for key in ("image", "context", "path"))
        code, roots = model.expected(row)
        actual, context = model.oracle(row["image"], row["context"], row["path"])
        self.assertEqual((actual, (row["image"], context, row["path"])),
                         (code, roots), row["name"])
        self.assertEqual(before, tuple(hashlib.sha256(row[key]).hexdigest()
                                      for key in ("image", "context", "path")))
        self.assertEqual(context[:128], row["context"][:128])
        return code, context

    def test_binding_and_exact_layout(self):
        binding = model.binding()
        self.assertEqual(binding["roots"], ["image", "context", "captured_path"])
        self.assertEqual((binding["context_bytes"], binding["captured_path_bytes"]),
                         (1336192, 4096))
        self.assertEqual(binding["negative_directory_query_range"], [23328, 23336])
        self.assertEqual(binding["flags_low32"], [0, 65536, 524288, 589824])
        self.assertEqual(model.EXPORT, "native_ext2_typed_openat_v1")

    def test_independent_tree_and_raw_goldens(self):
        names, counts = set(), {"positive": 0, "negative": 0, "query_negative": 0}
        for row in cases.selected_cases():
            self.assertNotIn(row["name"], names)
            names.add(row["name"])
            code, _ = self.assert_case(row)
            counts["negative" if code >= 1 << 63 else "positive"] += 1
            counts["query_negative"] += row["fact"].get("adapter_query") is not None
        OBSERVED["goldens"] = {"total": len(names), **counts, "names": sorted(names)}
        self.assertGreater(counts["positive"], 0)
        self.assertGreater(counts["negative"], 0)
        self.assertGreater(counts["query_negative"], 0)

    def test_three_geometries_and_authored_payloads(self):
        for bs in (1024, 2048, 4096):
            fixture = cases.fixture(bs)
            superblock = model.metadata.admit_super(fixture["image"])
            self.assertEqual(superblock["block_size"], bs)
            for inode, payload in fixture["directory_payloads"].items():
                self.assertEqual(model.directory_payload(fixture["image"], inode), payload)
            for inode in (2, 3, 4, 5, 6, 9):
                at, mode = model.metadata.admit_inode(fixture["image"], inode, superblock)
                self.assertEqual(at, fixture["inode_sites"][inode])
                self.assertEqual(mode & 0xf000, fixture["nodes"][inode]["kind"])

    def test_golden_path_is_not_raw_resolver_output(self):
        tree = ast.parse(inspect.getsource(model.expected))
        calls = {n.func.id for n in ast.walk(tree)
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        self.assertNotIn("oracle", calls)
        self.assertNotIn("resolve_image", calls)
        self.assertIn("publish_fact", calls)
        logical = inspect.getsource(model.logical_target)
        self.assertNotIn("admit_inode", logical)
        self.assertNotIn("mapped_block", logical)
        self.assertNotIn("find_name", logical)

    def test_capacity_and_generation_before_capture(self):
        fixture = cases.fixture()
        crowded = cases.owner.initialized(cases.owner.canonical(
            [dict(fd=i, object=0) for i in range(8)]))
        for raw_path in (bytes(4096), b"x" * 4096, model.captured(b"absent")):
            row = cases.row("capacity", fixture, path=raw_path, before=crowded,
                            dirfd=model.MASK, image=b"", errno=24)
            self.assert_case(row)
        before = cases.owner.changed_state(cases.fresh(),
                  lambda state: state["ofd"][0].__setitem__(0, model.MASK))
        self.assert_case(cases.row("generation", fixture, b"", before=before,
                                   image=b"", errno=75))

    def test_full_u64_number_low32_arguments(self):
        fixture = cases.fixture()
        self.assert_case(cases.row("wide-number", fixture, nr=(1 << 32) | 257, errno=38))
        self.assert_case(cases.row("wide-flags", fixture, b"/dir",
                                  flags=(0xffffffff << 32) | model.O_DIRECTORY))
        before = cases.directory_context(fixture)
        self.assert_case(cases.row("wide-fd", fixture, b"leaf", before=before,
                                  dirfd=0xffffffff00000000, start=3))
        for opaque in (0, model.MASK):
            self.assert_case(cases.row("opaque", fixture, opaque=opaque, mode=opaque))

    def test_first_nul_length_and_raw_bytes(self):
        fixture = cases.fixture()
        path = model.captured(b"/file", suffix=b"/nonexistent" * 400)
        self.assert_case(cases.row("suffix", fixture, path=path))
        self.assert_case(cases.row("binary", fixture, b"/" + cases.BYTE_NAME))
        self.assert_case(cases.row("255", fixture, b"/" + cases.LONG))
        self.assert_case(cases.row("256", fixture, b"/" + b"x" * 256, errno=36))
        self.assert_case(cases.row("no-nul", fixture, path=b"x" * 4096, errno=36))

    def test_dot_identity_and_root_parent_do_not_scan(self):
        fixture = cases.fixture()
        for path, expected in ((b".", 2), (b"/", 2), (b"/..", 2)):
            row = cases.row("root-dot", fixture, path)
            result = model.explain(row["image"], row["context"], row["path"])
            self.assertEqual(result["target_inode"], expected)
            self.assertFalse(any(t["kind"] == "full-raw-name-scan" for t in result["trace"]))
        row = cases.row("false-dot", fixture, b"/false-dot/.")
        result = model.explain(row["image"], row["context"], row["path"])
        self.assertEqual(result["target_inode"], 9)
        scans = [t["component_hex"] for t in result["trace"] if t["kind"] == "full-raw-name-scan"]
        self.assertEqual(scans, [b"false-dot".hex()])
        self.assert_case(cases.row("nonroot-parent", fixture, b"/false-dot/..", errno=95))

    def test_exact_negative_query_range_and_canary_rejection(self):
        fixture = cases.fixture()
        broken = cases.changed_image(fixture, fixture["inode_sites"][3] + 40, 0)
        row = cases.row("linear-refusal", fixture, b"/dir", image=broken,
                        errno=5, adapter_query=3)
        code, context = self.assert_case(row)
        expected = bytearray(row["context"])
        cases.owner.put(expected, model.QUERY, 3)
        self.assertEqual(context, bytes(expected))
        wrong = bytearray(context)
        wrong[model.DIRECTORY + 31] ^= 1
        self.assertNotEqual((code, bytes(wrong)), model.oracle(row["image"], row["context"], row["path"]))
        request_wrong = bytearray(context)
        request_wrong[32] ^= 1
        self.assertNotEqual((code, bytes(request_wrong)), model.oracle(row["image"], row["context"], row["path"]))

    def test_full_scan_and_unselected_inode_limits(self):
        nodes = cases.nodes_for_tree()
        nodes[2]["entries"] += [(b"other", 31, 1), (b"duplicate", 5, 1), (b"duplicate", 6, 1)]
        fixture = cases.serialize(nodes)
        self.assert_case(cases.row("unselected-facts", fixture))
        self.assert_case(cases.row("selected-duplicate", fixture, b"/duplicate", errno=5))
        self.assert_case(cases.row("selected-unallocated", fixture, b"/other", errno=5))
        late = cases.fixture(root_blocks=2)
        image = cases.changed_image(late, late["data_blocks"][2][1] * 1024 + 4, 0, 2)
        self.assert_case(cases.row("late-malformed", late, image=image, errno=5))

    def test_current_type_precedes_long_component_and_dot(self):
        fixture = cases.fixture()
        self.assert_case(cases.row("regular-length", fixture, b"/file/" + b"x" * 256, errno=20))
        self.assert_case(cases.row("regular-dot", fixture, b"/file/.", errno=20))
        self.assert_case(cases.row("symlink-length", fixture, b"/sym/" + b"x" * 256, errno=40))
        self.assert_case(cases.row("special-dot", fixture, b"/fifo/.", errno=95))

    def test_direct_single_double_maximum(self):
        fixture = cases.fixture(1024, large_blocks=1024)
        logical = fixture["directory_payloads"][10]
        self.assertEqual(len(logical), 1048576)
        physical = fixture["data_blocks"][10]
        self.assertEqual(len(set(physical)), 1024)
        self.assertGreater(len(fixture["pointer_blocks"]), 1)
        self.assertEqual(model.directory_payload(fixture["image"], 10), logical)
        self.assert_case(cases.row("maximum-target", fixture, b"/big/last"))
        self.assert_case(cases.row("maximum-directory", fixture, b"/big"))

    def test_original_oracle_globals_and_request_preserved(self):
        fixture = cases.fixture()
        identity = (id(model.regular.oracle), id(model.owner.oracle),
                    model.regular.oracle.__globals__, model.owner.oracle.__globals__)
        row = cases.row("request-canaries", fixture, b"/dir",
                        opaque=model.MASK, flags=(0xfeed << 32) | model.O_CLOEXEC)
        before = row["context"]
        _, after = self.assert_case(row)
        self.assertEqual(after[:128], before[:128])
        self.assertEqual(identity[:2], (id(model.regular.oracle), id(model.owner.oracle)))
        self.assertIs(identity[2], vars(model.regular))
        self.assertIs(identity[3], vars(model.owner))

    def test_model_barrier_is_installed(self):
        # Explicitly ask the audit hook about forbidden events; do not actually
        # start a process, load a library, or resolve/call a native symbol.
        for event, args in (("subprocess.Popen", ("never",)), ("os.system", ("never",)),
                            ("ctypes.dlopen", ("never.so",)), ("ctypes.call_function", ())):
            with self.assertRaises(RuntimeError):
                model_only(event, args)

def main():
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(Models))
    print(json.dumps({
        "schema": "heptakernel.ext2-typed-openat-models.v1",
        "status": "PASS" if result.wasSuccessful() else "FAIL",
        "tests": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
        "observed": OBSERVED, "binding": model.binding(),
        "new_hia_compilers": 0, "new_decoders": 0, "new_native_calls": 0,
        "new_subject_loads": 0, "new_guests": 0, "new_syscalls_under_test": 0,
    }, sort_keys=True))
    return 0 if result.wasSuccessful() else 1

if __name__ == "__main__":
    raise SystemExit(main())
