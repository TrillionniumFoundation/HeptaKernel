#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Short source, data-integrity and call-isolation controls; no real image run."""
from __future__ import annotations
import ast
import hashlib
import json
import math
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import author_current102_provenance_v2 as author
import current102_provenance_v2_runtime as runtime
import current102_provenance_v2_spool as spool


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def fixture_units(directory, trace, *, external_readers=0):
    """Independent 27-node byte fixture, explicitly not a HIA or ELF campaign."""
    functions, modules, segments, plans, contracts = {}, {}, {}, {}, {}
    base = None
    built = None
    for index in reversed(range(len(author.CHAIN))):
        module = author.CHAIN[index]
        child = index + 1 < len(author.CHAIN)
        blob = Path(directory) / ("node-" + str(index) + ".bin")
        raw = ("complete fixture input " + str(index)).encode()
        blob.write_bytes(raw)
        external = child and index < external_readers
        child_expression = "read_preserved_runtime(built)" if external else "built['child']"
        verify_child = ("    original = " + child_expression + "\n    base.verify_build(original)\n") if child else ""
        bind_child = ("    previous = base.linked_binding(" + child_expression + ", linked, image, "
                      "bootcall_inputs={'token': INDEX})\n") if child else "    previous = {'nodes': []}\n"
        reader_source = (
            "def read_preserved_runtime(built):\n"
            "    trace.append(('reader-prefix', INDEX))\n"
            "    receipt = built['child_receipt']\n"
            "    raw = Path(receipt['path']).read_bytes()\n"
            "    assert len(raw) == receipt['bytes'] and digest(raw) == receipt['sha256']\n"
            "    result = json.loads(raw)\n"
            "    assert result['schema'] == 'fixture-' + str(INDEX + 1)\n"
            "    trace.append(('reader-suffix', INDEX))\n"
            "    return result\n\n"
        ) if external else ""
        source = reader_source + (
            "def verify_build(built):\n"
            "    trace.append(('verify-prefix', INDEX))\n"
            "    assert built['schema'] == SCHEMA\n"
            "    assert digest(Path(built['blob']).read_bytes()) == built['digest']\n"
            + verify_child +
            "    assert built['tail'] == INDEX + 700\n"
            "    trace.append(('verify-suffix', INDEX))\n"
            "    return built\n\n"
            "def linked_binding(built, linked, image, *, bootcall_inputs=None):\n"
            "    verify_build(built)\n"
            "    trace.append(('bind-prefix', INDEX))\n"
            "    assert bootcall_inputs == INCOMING\n"
            + bind_child +
            "    assert Path(linked).read_bytes() == IMAGE\n"
            "    assert Path(image).read_bytes() == IMAGE\n"
            "    assert digest(Path(built['blob']).read_bytes()) == built['digest']\n"
            "    trace.append(('bind-suffix', INDEX))\n"
            "    return {'nodes': previous['nodes'] + [INDEX], 'image_bytes': len(IMAGE)}\n"
        )
        namespace = dict(INDEX=index, SCHEMA="fixture-" + str(index), trace=trace,
                         digest=digest, Path=Path, json=json, base=base, IMAGE=b"complete.fixture.image",
                         INCOMING=None if index == 0 else {"token": index - 1})
        exec(compile(source, "<original-fixture-" + str(index) + ">", "exec"), namespace)
        original = types.SimpleNamespace(verify_build=namespace["verify_build"],
                                         linked_binding=namespace["linked_binding"])
        if external:
            original.read_preserved_runtime = namespace["read_preserved_runtime"]
        changed, detail = author.derive_unit(module, source)
        assert author.inverse(changed, detail["edits"]) == source
        definitions = {node.name: node for node in ast.parse(changed).body
                       if isinstance(node, ast.FunctionDef)}
        copied = dict(namespace)
        exec(compile(changed, "<derived-fixture-" + str(index) + ">", "exec"), copied)
        contracts[module] = {"derived": {"path": "fixture/" + module + ".py",
                                         "sha256": digest(changed.encode())}}
        for name in ("verify_build", "linked_binding"):
            functions[module, name] = copied[name]
            plan, parts = author.continuation_functions(definitions[name])
            plans[module, name] = plan
            for label, definition in parts.items():
                tree = ast.fix_missing_locations(ast.Module(body=[definition], type_ignores=[]))
                scope = dict(namespace)
                exec(compile(tree, "<fixture-continuation>", "exec"), scope)
                segments[module, name, label] = scope[definition.name]
        modules[module] = original
        document = dict(schema="fixture-" + str(index), blob=str(blob),
                        digest=digest(raw), tail=index + 700)
        if external:
            child_path = Path(directory) / ("child-of-" + str(index) + ".json")
            child_raw = json.dumps(built, sort_keys=True).encode()
            child_path.write_bytes(child_raw)
            document["child_receipt"] = dict(path=str(child_path), bytes=len(child_raw), sha256=digest(child_raw))
        elif child:
            document["child"] = built
        built, base = document, original

    def outer(original, selected, inventory, linked, image, *, _v2):
        return _v2.bind_top(original, linked, image)

    functions[author.OUTER, "linked_binding"] = outer
    units = types.SimpleNamespace(functions=functions, modules=modules, segments=segments,
                                  plans=plans, contract={"units": contracts})
    left, right = Path(directory) / "left.bin", Path(directory) / "right.bin"
    left.write_bytes(b"complete.fixture.image")
    right.write_bytes(b"complete.fixture.image")
    return units, built, base, left, right


class ValueGraphTests(unittest.TestCase):
    def test_original_types_aliases_and_dictionary_order_survive(self):
        shared = {"last": [1, True, None, -0.0], "first": "text"}
        path = Path("/a/b")
        value = {"part": shared, "arguments": (shared, path), "path": path}
        restored = spool.decode(json.loads(json.dumps(spool.encode(value))))
        self.assertEqual(restored, value)
        self.assertIs(restored["part"], restored["arguments"][0])
        self.assertIs(restored["path"], restored["arguments"][1])
        self.assertIs(type(restored["arguments"]), tuple)
        self.assertEqual(list(restored["part"]), ["last", "first"])
        self.assertIs(type(restored["part"]["last"][1]), bool)
        self.assertEqual(math.copysign(1, restored["part"]["last"][3]), -1)

    def test_unknown_executable_tags_cycles_and_orphans_are_rejected(self):
        for tag in ("pickle", "reduce", "call", "import", "eval"):
            with self.assertRaisesRegex(ValueError, "Unknown continuation"):
                spool.decode({"schema": spool.SCHEMA, "root": ["ref", 0], "nodes": [[tag, "os.system"]]})
        cycle = []; cycle.append(cycle)
        with self.assertRaisesRegex(ValueError, "Cyclic"):
            spool.encode(cycle)
        bad = spool.encode({"a": 1}); bad["nodes"].append(["list", []])
        with self.assertRaisesRegex(ValueError, "Unreachable"):
            spool.decode(bad)

    def test_snapshot_origin_same_invocation_and_complete_bytes_are_required(self):
        with tempfile.TemporaryDirectory() as temp:
            first = spool.BlobStore(Path(temp) / "first")
            second = spool.BlobStore(Path(temp) / "second")
            origin = {"owner": "fixture", "phase": "prefix", "source_sha256": "a" * 64}
            row = first.put_values({"before": [1, 2]}, origin)
            self.assertEqual(first.get_values(row, origin), {"before": [1, 2]})
            with self.assertRaisesRegex(ValueError, "does not belong"):
                second.get(row)
            with self.assertRaisesRegex(ValueError, "does not belong"):
                first.get(dict(row))
            with self.assertRaisesRegex(ValueError, "origin differs"):
                first.get_values(row, {**origin, "phase": "suffix"})
            path = Path(row["path"])
            path.chmod(0o600); path.write_bytes(b"corrupt snapshot"); path.chmod(0o400)
            with self.assertRaisesRegex(ValueError, "bytes or identity changed"):
                first.get_values(row, origin)
            first.close()
            with self.assertRaisesRegex(ValueError, "does not belong"):
                first.get(row)
            second.close()


class ReadEpochTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hepta-v2-reader-")
        self.directory = Path(self.temp.name)
        self.path = self.directory / "input.bin"
        self.path.write_bytes(b"all original bytes\n")

    def tearDown(self):
        self.temp.cleanup()

    def test_real_return_bytes_are_spooled_and_finally_reread(self):
        epoch = runtime.ReadEpoch(self.directory)
        with epoch:
            self.assertEqual(self.path.read_bytes(), b"all original bytes\n")
            epoch.phase = "BIND"
            self.assertEqual(self.path.read_bytes(), b"all original bytes\n")
            epoch.phase = "VERIFY"
            self.assertTrue(all("raw" not in row for row in epoch.records.values()))
            result = epoch.finish()
        self.assertEqual(result["input_files"], 1)
        self.assertEqual(result["observed_complete_reads"], 2)
        self.assertEqual(result["final_complete_rereads"], 1)
        self.assertEqual(epoch.records, {})

    def test_text_reader_binds_full_bytes_with_original_newline_semantics(self):
        self.path.write_bytes(b"alpha\r\nbeta\r\n")
        with runtime.ReadEpoch(self.directory) as epoch:
            self.assertEqual(self.path.read_text(encoding="ascii"), "alpha\nbeta\n")
            result = epoch.finish()
        self.assertEqual(result["complete_input_bytes"], 13)

    def test_unknown_reader_and_late_binding_input_are_rejected(self):
        with self.assertRaisesRegex(runtime.UnsupportedInputRead, "outside an observed complete Path reader"):
            with runtime.ReadEpoch(self.directory):
                with self.path.open("rb") as stream:
                    stream.read()
        with self.assertRaisesRegex(runtime.VerificationError, "absent from this invocation"):
            with runtime.ReadEpoch(self.directory) as epoch:
                epoch.phase = "BIND"
                self.path.read_bytes()

    def test_caught_observer_failure_cannot_certify_the_call(self):
        with runtime.ReadEpoch(self.directory) as epoch:
            try:
                with self.path.open("rb") as stream:
                    stream.read()
            except runtime.UnsupportedInputRead:
                pass
            with self.assertRaisesRegex(runtime.VerificationError, "interrupted or failed"):
                epoch.finish()

    def test_final_read_detects_external_mutation(self):
        with self.assertRaisesRegex(ValueError, "Complete final input readback differs"):
            with runtime.ReadEpoch(self.directory) as epoch:
                self.path.read_bytes()
                subprocess.run([sys.executable, "-I", "-S", "-B", "-c",
                    "from pathlib import Path;import sys;Path(sys.argv[1]).write_bytes(b'changed')",
                    str(self.path)], check=True)
                epoch.finish()

    def test_preexisting_integer_descriptor_open_is_rejected_and_poisoned(self):
        descriptor = os.open(self.path, os.O_RDONLY)
        try:
            with runtime.ReadEpoch(self.directory) as epoch:
                with self.assertRaisesRegex(runtime.UnsupportedInputRead, "file-descriptor open"):
                    with open(descriptor, "rb", closefd=False) as stream:
                        stream.read()
                self.assertEqual(epoch.records, {})
                self.assertTrue(epoch.failed)
                with self.assertRaisesRegex(runtime.VerificationError, "interrupted or failed"):
                    epoch.finish()
        finally:
            os.close(descriptor)

    def test_private_scratch_path_writes_and_complete_readback_remain_supported(self):
        with runtime.ReadEpoch(self.directory) as epoch:
            path = epoch.derived_directory / "private-result.bin"
            path.write_bytes(b"complete derived output")
            self.assertEqual(path.read_bytes(), b"complete derived output")
            result = epoch.finish()
        self.assertEqual(result["scratch_outputs"], 1)
        self.assertEqual(result["input_files"], 0)
        self.assertFalse(result["global_io_interception"])

    def test_fresh_call_reads_fresh_bytes(self):
        first = runtime.ReadEpoch(self.directory)
        with first:
            self.path.read_bytes(); before = first.finish()
        self.path.write_bytes(b"new call bytes")
        second = runtime.ReadEpoch(self.directory)
        with second:
            self.assertEqual(self.path.read_bytes(), b"new call bytes")
            after = second.finish()
        self.assertNotEqual(before["input_manifest_sha256"], after["input_manifest_sha256"])
        self.assertNotEqual(first.store.nonce, second.store.nonce)
        self.assertFalse(first.records or second.records)


class SourceDerivationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files, cls.contract = author.prepare(ROOT)

    def make_source_copy(self, directory):
        root = Path(directory)
        for relative in author.PINNED:
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ROOT / relative).read_bytes())
        for relative, raw in self.files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        return root

    def test_complete_inverse_and_all_written_artifacts_match(self):
        self.assertEqual(len(self.contract["units"]), 28)
        self.assertEqual(len(self.contract["chain"]), 27)
        for relative, expected in self.files.items():
            self.assertEqual((ROOT / relative).read_bytes(), expected)
        for detail in self.contract["units"].values():
            raw = self.files[detail["derived"]["path"]].decode("ascii")
            restored = author.inverse(raw, detail["edits"]).encode("ascii")
            self.assertEqual(restored, (ROOT / detail["original"]["path"]).read_bytes())
            self.assertEqual(digest(restored), detail["original"]["sha256"])

    def test_every_derived_entry_requires_explicit_capability(self):
        total = 0
        for detail in self.contract["units"].values():
            tree = ast.parse(self.files[detail["derived"]["path"]])
            definitions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
            for name in detail["functions"]:
                args = definitions[name].args
                index = [arg.arg for arg in args.kwonlyargs].index("_v2")
                self.assertIsNone(args.kw_defaults[index])
                total += 1
        self.assertEqual(total, 57)

    def test_all_child_barriers_reconstruct_complete_statement_order(self):
        total = 0
        for name in author.CHAIN:
            detail = self.contract["units"][name]
            definitions = {node.name: node for node in ast.parse(self.files[detail["derived"]["path"]]).body
                           if isinstance(node, ast.FunctionDef)}
            for function in ("verify_build", "linked_binding"):
                plan, parts = author.continuation_functions(definitions[function])
                self.assertEqual(plan, detail["continuations"][function])
                if plan["kind"] == "terminal":
                    self.assertEqual(name, author.CHAIN[-1])
                    self.assertEqual(parts, {})
                    continue
                self.assertTrue(plan["statements_reconstructed_exactly"])
                total += 1
                barrier = definitions[function].body[plan["barrier_index"]]
                if function == "verify_build":
                    self.assertIsInstance(barrier, ast.Expr)
                    self.assertIsNone(plan["result_target"])
                else:
                    self.assertIsInstance(barrier, ast.Assign)
                    self.assertEqual(plan["result_target"], "previous")
        self.assertEqual(total, 52)
        reader_owners = [name for name in author.CHAIN if self.contract["units"][name]["movements"].get(
            "Keep the exact predecessor reader and bind its complete result to this invocation.", 0)]
        self.assertEqual(len(reader_owners), 24)
        self.assertIn("disk_init_exec_prepare_runtime_build_support", reader_owners)
        self.assertIn("disk_init_exec_fetch_build_support", reader_owners)
        usercopy = self.contract["units"]["disk_init_usercopy_runtime_build_support"]
        self.assertNotIn("name", usercopy["continuations"]["verify_build"]["state_names"])
        bootcall = self.contract["units"]["disk_init_import_prepare_runtime_build_support"]
        self.assertEqual(bootcall["continuations"]["linked_binding"]["child_keywords"],
                         [{"name": "bootcall_inputs", "expression": "inputs"}])

    def test_source_change_outside_selected_functions_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = self.make_source_copy(temp)
            relative = next(iter(author.PINNED))
            path = root / relative
            path.write_bytes(path.read_bytes() + b"\n# a changed unrelated source byte\n")
            with self.assertRaisesRegex(ValueError, "Pinned original source differs"):
                author.prepare(root)

    def test_removed_derived_assertion_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = self.make_source_copy(temp)
            detail = self.contract["units"][author.CHAIN[0]]
            path = root / detail["derived"]["path"]
            source = path.read_text()
            self.assertIn("assert built['schema']", source)
            path.write_text(source.replace("assert built['schema']", "assert True or built['schema']", 1))
            with self.assertRaisesRegex(ValueError, "Derived source artifact differs"):
                author.check(root)

    def test_changed_movement_contract_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = self.make_source_copy(temp)
            path = root / author.CONTRACT
            document = json.loads(path.read_bytes())
            document["units"][author.CHAIN[0]]["continuations"]["linked_binding"]["child"] = "wrong-owner"
            path.write_bytes(author.canonical(document))
            with self.assertRaisesRegex(ValueError, "Derived source artifact differs"):
                author.check(root)


class RealSourceLoadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old_path = list(sys.path)
        cls.prior = {name: sys.modules.get(name) for name in (*author.CHAIN, author.OUTER)}
        cls.contract = author.check(ROOT)
        cls.units = runtime.SourceUnits(ROOT, cls.contract).prepare()

    @classmethod
    def tearDownClass(cls):
        cls.units.close()
        sys.path[:] = cls.old_path

    def test_fresh_private_namespaces_leave_original_module_names_untouched(self):
        self.assertGreater(len(self.units.modules), 200)
        self.assertEqual(len(self.units.functions), 57)
        self.assertEqual(len(self.units.segments), 104)
        for name, previous in self.prior.items():
            self.assertIs(sys.modules.get(name), previous)
        original = self.units.modules[author.CHAIN[0]]
        derived = self.units.functions[author.CHAIN[0], "verify_build"]
        self.assertIsNot(original.verify_build, derived)
        self.assertNotIn("_v2", original.verify_build.__code__.co_varnames)
        self.assertIn("_v2", derived.__code__.co_varnames)

    def test_all_27_real_verifiers_keep_initial_rejection_controls(self):
        for name in author.CHAIN[:-1]:
            with self.subTest(owner=name), self.assertRaises(AssertionError):
                self.units.functions[name, "verify_build"](
                    {"schema": "not-the-required-schema", "status": "COMPILED"}, _v2=None)
        with self.assertRaises(AssertionError):
            self.units.functions[author.CHAIN[-1], "verify_build"](
                {"source_inputs": {}}, _v2=None)

    def test_all_27_real_binders_reject_unqualified_invocations(self):
        with tempfile.TemporaryDirectory() as temp:
            with runtime.ReadEpoch(temp) as epoch:
                invocation = runtime.Invocation(self.units, epoch)
                for name in author.CHAIN:
                    with self.subTest(owner=name), self.assertRaisesRegex(
                            runtime.VerificationError, "lacks complete provenance"):
                        self.units.functions[name, "linked_binding"](
                            {}, "/not-read-left", "/not-read-right", _v2=invocation)
                invocation.close()

    def test_real_usercopy_prefix_does_not_spill_comprehension_local(self):
        name = "disk_init_usercopy_runtime_build_support"
        original = {"retained": 1}
        built = dict(schema=self.units.modules[name].SCHEMA, status="COMPILED",
                     preserved_vm_runtime_native=original, usercopy_providers={},
                     usercopy_frame={}, usercopy_transfer={})
        packet = self.units.segments[name, "verify_build", "prefix"](built, _v2=None)
        self.assertIs(packet["args"][0], original)
        self.assertIs(packet["state"]["original"], original)
        self.assertNotIn("name", packet["state"])
        self.assertEqual(packet["child"], "disk_init_vm_runtime_build_support")

    def test_second_loader_has_no_previous_module_or_result_instances(self):
        other = runtime.SourceUnits(ROOT, self.contract).prepare()
        names = list(other.registered)
        try:
            for name in self.units.modules:
                self.assertIsNot(self.units.modules[name], other.modules[name])
            self.assertNotEqual(self.units._serial, other._serial)
        finally:
            other.close()
        self.assertTrue(all(name not in sys.modules for name in names))
        self.assertTrue(self.units.modules)


class InvocationOrderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hepta-v2-27-node-fixture-")
        self.directory = Path(self.temp.name)
        self.trace = []
        self.units, self.built, self.original, self.left, self.right = fixture_units(
            self.directory, self.trace)

    def tearDown(self):
        self.temp.cleanup()

    def full_run(self):
        epoch = runtime.ReadEpoch(self.directory)
        invocation = runtime.Invocation(self.units, epoch)
        with epoch:
            invocation.qualify(self.built)
            self.left.read_bytes(); self.right.read_bytes()
            result = invocation.linked_binding(self.built, None, None, self.left, self.right)
            execution = invocation.finish()
            observed = epoch.finish()
        invocation.close()
        return result, execution, observed, epoch, invocation

    def test_27_node_fixture_matches_original_order_kwargs_and_binding_result(self):
        self.original.verify_build(self.built)
        qualifier_trace = list(self.trace)
        self.trace.clear()
        expected = self.original.linked_binding(self.built, self.left, self.right)
        old_trace = list(self.trace)
        self.assertEqual(sum(kind == "verify-prefix" for kind, _ in old_trace), 378)
        expected_binding_trace = [row for row in old_trace if row[0].startswith("bind-")]
        self.trace.clear()
        epoch = runtime.ReadEpoch(self.directory)
        invocation = runtime.Invocation(self.units, epoch)
        with epoch:
            returned = invocation.qualify(self.built)
            self.assertIs(returned, self.built)
            self.assertEqual(self.trace, qualifier_trace)
            self.assertEqual(sum(kind == "verify-prefix" for kind, _ in self.trace), 27)
            self.assertTrue(all(set(row) == {"payload", "complete"} for row in invocation.nodes.values()))
            self.left.read_bytes(); self.right.read_bytes()
            self.trace.clear()
            actual = invocation.linked_binding(self.built, None, None, self.left, self.right)
            self.assertEqual(actual, expected)
            self.assertEqual(self.trace, expected_binding_trace)
            self.assertFalse(any(row[0].startswith("verify-") for row in self.trace))
            execution, observed = invocation.finish(), epoch.finish()
        invocation.close()
        self.assertEqual(execution["provenance_nodes"], 27)
        self.assertEqual(execution["continuation_snapshots"], 52)
        self.assertEqual(execution["suspended_python_frames_retained"], 0)
        self.assertEqual(execution["decoded_native_reports_retained_in_registry"], 0)
        self.assertEqual(observed["input_files"], 29)
        self.assertEqual(observed["observed_complete_reads"], 110)
        self.assertEqual(observed["final_complete_rereads"], 29)
        self.assertFalse(invocation.nodes or invocation.packet_rows or epoch.records)

    def test_private_binding_before_qualification_and_after_expiry_is_rejected(self):
        epoch = runtime.ReadEpoch(self.directory)
        invocation = runtime.Invocation(self.units, epoch)
        with self.assertRaisesRegex(runtime.VerificationError, "observation was interrupted"):
            invocation.qualify(self.built)
        with epoch:
            with self.assertRaisesRegex(runtime.VerificationError, "not fresh and qualified"):
                invocation.linked_binding(self.built, None, None, self.left, self.right)
            invocation.close()
            with self.assertRaisesRegex(runtime.VerificationError, "capability has expired"):
                invocation.qualify(self.built)

    def test_qualified_report_mutation_is_rejected_before_binding(self):
        with runtime.ReadEpoch(self.directory) as epoch:
            invocation = runtime.Invocation(self.units, epoch)
            invocation.qualify(self.built)
            self.built["tail"] += 1
            with self.assertRaisesRegex(runtime.VerificationError, "Qualified report data changed"):
                invocation.linked_binding(self.built, None, None, self.left, self.right)
            invocation.close()

    def test_original_parent_suffix_failure_is_still_executed_at_same_boundary(self):
        bad = self.built
        for _ in range(5):
            bad = bad["child"]
        bad["tail"] = -1
        with self.assertRaises(AssertionError):
            self.original.verify_build(self.built)
        expected = list(self.trace)
        self.trace.clear()
        with runtime.ReadEpoch(self.directory) as epoch:
            invocation = runtime.Invocation(self.units, epoch)
            with self.assertRaises(AssertionError):
                invocation.qualify(self.built)
            self.assertEqual(self.trace, expected)
            self.assertFalse(invocation.qualified)
            with self.assertRaisesRegex(runtime.VerificationError, "did not finish"):
                invocation.finish()
            invocation.close()

    def test_corrupt_saved_continuation_cannot_resume_parent(self):
        class CorruptRestore(runtime.Invocation):
            altered = False
            def _restore_packet(self, name, function):
                if not self.altered:
                    row = self.packet_rows[name, function]
                    with self.epoch.quiet():
                        path = Path(row["path"])
                        path.chmod(0o600)
                        path.write_bytes(b"changed continuation")
                        path.chmod(0o400)
                    self.altered = True
                return super()._restore_packet(name, function)
        with runtime.ReadEpoch(self.directory) as epoch:
            invocation = CorruptRestore(self.units, epoch)
            with self.assertRaisesRegex(ValueError, "bytes or identity changed"):
                invocation.qualify(self.built)
            self.assertFalse(invocation.qualified)
            self.assertEqual(len(invocation.verification_order), 1)
            invocation.close()

    def test_new_invocation_cannot_reuse_preceding_success(self):
        result, execution, observed, first, previous = self.full_run()
        self.assertEqual(len(result["nodes"]), 27)
        leaf = self.built
        while "child" in leaf:
            leaf = leaf["child"]
        leaf["tail"] = -99
        second = runtime.ReadEpoch(self.directory)
        with second:
            invocation = runtime.Invocation(self.units, second)
            with self.assertRaises(AssertionError):
                invocation.qualify(self.built)
            self.assertFalse(invocation.qualified)
            invocation.close()
        self.assertNotEqual(first.store.nonce, second.store.nonce)
        self.assertTrue(previous.closed)
        self.assertFalse(previous.nodes or previous.packet_rows or first.records or second.records)



class ExternalReaderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hepta-v2-external-reader-")
        self.directory = Path(self.temp.name)
        self.trace = []
        self.units, self.built, self.original, self.left, self.right = fixture_units(
            self.directory, self.trace, external_readers=24)

    def tearDown(self):
        self.temp.cleanup()

    def test_all_original_readers_reexecute_and_complete_results_are_bound(self):
        self.original.verify_build(self.built)
        expected_qualification = list(self.trace)
        self.trace.clear()
        expected = self.original.linked_binding(self.built, self.left, self.right)
        self.trace.clear()
        with runtime.ReadEpoch(self.directory) as epoch:
            invocation = runtime.Invocation(self.units, epoch)
            invocation.qualify(self.built)
            self.assertEqual(self.trace, expected_qualification)
            self.assertEqual(invocation.predecessor_reader_calls, 24)
            self.left.read_bytes(); self.right.read_bytes()
            self.trace.clear()
            actual = invocation.linked_binding(self.built, None, None, self.left, self.right)
            self.assertEqual(actual, expected)
            self.assertEqual([index for kind, index in self.trace if kind == "reader-prefix"], list(range(24)))
            self.assertEqual([index for kind, index in self.trace if kind == "reader-suffix"], list(range(24)))
            execution, observed = invocation.finish(), epoch.finish()
            invocation.close()
        self.assertEqual(execution["original_predecessor_reader_calls"], 48)
        self.assertEqual(observed["input_files"], 53)
        self.assertEqual(observed["observed_complete_reads"], 158)
        self.assertEqual(observed["final_complete_rereads"], 53)

    def test_original_reader_receipt_failure_is_not_replaced_by_child_success(self):
        self.built["child_receipt"]["sha256"] = "0" * 64
        with self.assertRaises(AssertionError):
            self.original.verify_build(self.built)
        expected = list(self.trace)
        self.trace.clear()
        with runtime.ReadEpoch(self.directory) as epoch:
            invocation = runtime.Invocation(self.units, epoch)
            with self.assertRaises(AssertionError):
                invocation.qualify(self.built)
            self.assertEqual(self.trace, expected)
            self.assertEqual(invocation.verification_order, [])
            self.assertFalse(invocation.qualified)
            invocation.close()


class SealedAliasTests(unittest.TestCase):
    def memfd(self, raw, *, sealed):
        descriptor = os.memfd_create("hepta-v2-test-input",
            getattr(os, "MFD_CLOEXEC", 1) | getattr(os, "MFD_ALLOW_SEALING", 2))
        self.addCleanup(self.close_if_open, descriptor)
        os.write(descriptor, raw)
        if sealed:
            runtime.fcntl.fcntl(descriptor, getattr(runtime.fcntl, "F_ADD_SEALS", 1033), runtime._ALL_SEALS)
        return descriptor

    @staticmethod
    def close_if_open(descriptor):
        try:
            os.close(descriptor)
        except OSError:
            pass

    def test_closed_fully_sealed_alias_stays_bound_to_complete_original(self):
        with tempfile.TemporaryDirectory() as temp:
            original = Path(temp) / "original.bin"
            original.write_bytes(b"complete sealed alias bytes")
            descriptor = self.memfd(original.read_bytes(), sealed=True)
            with runtime.ReadEpoch(temp) as epoch:
                original.read_bytes()
                epoch.phase = "BIND"
                self.assertEqual(Path("/proc/self/fd/" + str(descriptor)).read_bytes(),
                                 b"complete sealed alias bytes")
                os.close(descriptor)
                epoch.phase = "VERIFY"
                result = epoch.finish()
            self.assertEqual(result["sealed_alias_observations"], 1)
            self.assertEqual(result["input_files"], 1)
            self.assertEqual(result["final_complete_rereads"], 1)

    def test_unsealed_or_unqualified_alias_is_rejected(self):
        for sealed, raw, message in (
                (False, b"complete sealed alias bytes", "not fully sealed"),
                (True, b"another complete input", "no complete original input")):
            with self.subTest(sealed=sealed), tempfile.TemporaryDirectory() as temp:
                original = Path(temp) / "original.bin"
                original.write_bytes(b"complete sealed alias bytes")
                descriptor = self.memfd(raw, sealed=sealed)
                with self.assertRaisesRegex(runtime.VerificationError, message):
                    with runtime.ReadEpoch(temp) as epoch:
                        original.read_bytes()
                        Path("/proc/self/fd/" + str(descriptor)).read_bytes()
                os.close(descriptor)

if __name__ == "__main__":
    unittest.main(verbosity=2)
