#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real host clocks and metadata fixtures; no kernel/native/guest execution."""
from __future__ import annotations
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from types import ModuleType, SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
PROVIDER = ROOT / "tools/disk_init_uname_runtime107_provider_v1.py"
FUNCTIONS = (
    "clock_pairs", "clock_constant", "clock_json", "canonical_clock_bytes",
    "validate_clock_domain", "clock_domain", "clock_subject", "validate_execution_clock_shape",
    "validate_execution_clock", "freeze_execution_bindings", "read_execution_clock",
    "clock_views", "execution_views", "execution_freeze", "require_live_execution",
)


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def load_provider_clock():
    tree = ast.parse(PROVIDER.read_text())
    selected = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                and node.name in FUNCTIONS]
    assert {node.name for node in selected} == set(FUNCTIONS)
    names = ("SCHEMA", "CLOCK_SCHEMA")
    assignments = {target.id: ast.literal_eval(node.value)
        for node in tree.body if isinstance(node, ast.Assign)
        for target in node.targets if isinstance(target, ast.Name) and target.id in names}
    assert set(assignments) == set(names)
    module = ModuleType("runtime107_clock_exact_body_capsule")
    module.__dict__.update(__file__=str(PROVIDER), Path=Path, hashlib=hashlib, json=json,
        os=os, re=re, sys=sys, time=time, identity=identity, **assignments,
        predecessor=SimpleNamespace(SCHEMA="heptakernel.disk-init-user-entry-runtime-provider.v1"))
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(PROVIDER), "exec"), module.__dict__)
    return module


def raw_views(root, historical=None):
    """Small non-ELF byte fixtures, never accepted as kernel qualification."""
    root = Path(root)
    historical = time.monotonic_ns() + 10**18 if historical is None else historical
    result = []
    for count, schema in ((107, "heptakernel.disk-init-uname-runtime107-provider.v1"),
                          (105, "heptakernel.disk-init-user-entry-runtime-provider.v1")):
        paths = {name: root / (str(count) + "-" + name) for name in ("report.json", "image", "linked")}
        for name, path in paths.items():
            path.write_bytes((str(count) + " metadata fixture " + name + "\n").encode())
        view = dict(schema=schema, native_linked_object_count=count,
            source_report=identity(paths["report.json"]),
            executable=dict(image=identity(paths["image"]), linked=identity(paths["linked"])),
            image_frozen_monotonic_ns=historical + count, fixture_not_kernel_evidence=True)
        result.append(view)
    result[0]["retained_baseline_report"] = result[1]["source_report"]
    return tuple(result)


def test_clock_domain(provider):
    """Use a declared domain fixture when this host cannot expose time namespaces."""
    try:
        return provider.clock_domain(), True
    except FileNotFoundError:
        return dict(schema=provider.CLOCK_SCHEMA + ".domain", clock="CLOCK_MONOTONIC",
            boot_id="00000000-0000-0000-0000-000000000001",
            time_namespace=dict(device=1, inode=1),
            time_namespace_offsets=dict(monotonic=[0, 0], boottime=[0, 0])), False


def fixture_views(root, provider, *, completed=10):
    view, baseline = raw_views(root)
    record = dict(schema=provider.CLOCK_SCHEMA, status="BOUND", clock_domain=test_clock_domain(provider)[0],
        binding_started_monotonic_ns=completed - 1, binding_completed_monotonic_ns=completed,
        subjects=dict(runtime107=provider.clock_subject(view), unconnected105=provider.clock_subject(baseline)),
        producer=dict(python=identity(sys.executable), provider=identity(PROVIDER)),
        original_reports_rewritten=False, historical_timestamps_compared_across_clock_domains=False,
        new_guest_executions=0)
    path = Path(root) / "execution-clock.json"
    path.write_bytes(provider.canonical_clock_bytes(record))
    return provider.clock_views(path, view, baseline, live=False)


class ExecutionClockTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="runtime107-clock-unit-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.provider = load_provider_clock()
        self.real_domain_reader = self.provider.clock_domain
        self.domain, self.host_domain_observed = test_clock_domain(self.provider)
        if not self.host_domain_observed:
            self.provider.clock_domain = lambda: copy.deepcopy(self.domain)
        self.view, self.baseline = raw_views(self.root)
        self.originals = {receipt["path"]: Path(receipt["path"]).read_bytes()
            for subject in (self.view, self.baseline)
            for receipt in (subject["source_report"], subject["executable"]["image"],
                            subject["executable"]["linked"])}
        self.verified = []
        def verify(path):
            self.assertEqual(str(path), self.view["source_report"]["path"])
            self.verified.append("107")
            return copy.deepcopy(self.view)
        def unconnected(view):
            self.assertEqual(view, self.view)
            self.verified.append("105")
            return copy.deepcopy(self.baseline)
        self.provider.verify = verify
        self.provider.unconnected = unconnected
        self.path = self.root / "execution-clock.json"

    def create(self):
        view, baseline, record = self.provider.freeze_execution_bindings(self.view["source_report"]["path"])
        self.path.write_bytes(self.provider.canonical_clock_bytes(record))
        return view, baseline, record

    def test_both_older_host_timestamps_can_exceed_current_real_monotonic(self):
        view, baseline, record = self.create()
        current = time.monotonic_ns()
        self.assertGreater(view["image_frozen_monotonic_ns"], current)
        self.assertGreater(baseline["image_frozen_monotonic_ns"], current)
        self.assertEqual(self.verified, ["107", "105"])
        current_views = self.provider.clock_views(self.path, view, baseline, live=True)
        for original, actual in zip((view, baseline), current_views):
            self.assertEqual(actual["image_frozen_monotonic_ns"], original["image_frozen_monotonic_ns"])
            self.assertEqual(self.provider.execution_freeze(actual), record["binding_completed_monotonic_ns"])
            self.assertLess(self.provider.require_live_execution(actual), time.monotonic_ns())
        self.assertLess(record["binding_started_monotonic_ns"], record["binding_completed_monotonic_ns"])
        for path, raw in self.originals.items():
            self.assertEqual(Path(path).read_bytes(), raw)

    def test_real_child_interpreter_clock_and_available_domain_observation(self):
        view, baseline, record = self.create()
        source = PROVIDER.read_text()
        names = {"validate_clock_domain", "clock_domain"}
        bodies = "\n\n".join(ast.get_source_segment(source, node)
            for node in ast.parse(source).body if isinstance(node, ast.FunctionDef) and node.name in names)
        script = ("import os,re,time,json\nfrom pathlib import Path\nCLOCK_SCHEMA=" +
                  repr(self.provider.CLOCK_SCHEMA) + "\n" + bodies +
                  "\ntry:\n domain=clock_domain()\nexcept FileNotFoundError:\n domain=None\n" +
                  "print(json.dumps(dict(domain=domain,now=time.monotonic_ns()),sort_keys=True))\n")
        result = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", script],
                                capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(result.stderr, b"")
        child = json.loads(result.stdout)
        self.assertEqual(child["domain"], record["clock_domain"] if self.host_domain_observed else None)
        self.assertGreater(child["now"], record["binding_completed_monotonic_ns"])

    def test_saved_aggregate_uses_fixed_receipt_without_sampling_current_clock(self):
        view, baseline, record = self.create()
        initial = self.provider.clock_views(self.path, view, baseline, live=False)
        initial_bytes = self.path.read_bytes()
        with mock.patch.object(self.provider, "clock_domain", side_effect=AssertionError("no live domain read")), \
             mock.patch.object(self.provider.time, "monotonic_ns", side_effect=AssertionError("no new timestamp")):
            restored = self.provider.execution_views(self.view["source_report"]["path"], self.path, live=False)
            self.assertEqual(restored, initial)
            for subject in restored:
                self.assertEqual(self.provider.execution_freeze(subject), record["binding_completed_monotonic_ns"])
        self.assertEqual(self.path.read_bytes(), initial_bytes)


    def test_live_reuse_on_different_boot_namespace_or_offsets_is_refused(self):
        view, baseline, record = self.create()
        for kind in ("boot", "namespace", "offset"):
            domain = copy.deepcopy(record["clock_domain"])
            if kind == "boot":
                domain["boot_id"] = "00000000-0000-0000-0000-000000000000"
            elif kind == "namespace":
                domain["time_namespace"]["inode"] += 1
            else:
                domain["time_namespace_offsets"]["monotonic"][0] += 1
            with self.subTest(kind=kind), mock.patch.object(self.provider, "clock_domain", return_value=domain):
                with self.assertRaises(AssertionError):
                    self.provider.clock_views(self.path, view, baseline, live=True)
                attached = self.provider.clock_views(self.path, view, baseline, live=False)
                with self.assertRaises(AssertionError):
                    self.provider.require_live_execution(attached[0])

    def test_binding_window_or_clock_change_during_verification_is_refused(self):
        domain = self.provider.clock_domain()
        changed = copy.deepcopy(domain)
        changed["time_namespace"]["inode"] += 1
        with mock.patch.object(self.provider, "clock_domain", side_effect=[domain, changed]):
            with self.assertRaises(AssertionError):
                self.provider.freeze_execution_bindings(self.view["source_report"]["path"])
        for times in ([10, 10], [10, 9], [0, 10], [True, 10]):
            with self.subTest(times=times), mock.patch.object(self.provider.time, "monotonic_ns", side_effect=times):
                with self.assertRaises(AssertionError):
                    self.provider.freeze_execution_bindings(self.view["source_report"]["path"])

    def test_unchanged_image_and_source_receipts_required_after_actual_callbacks(self):
        original = self.provider.unconnected
        def mutation(view):
            baseline = original(view)
            Path(view["executable"]["image"]["path"]).write_bytes(b"changed after verification")
            return baseline
        self.provider.unconnected = mutation
        with self.assertRaises(AssertionError):
            self.provider.freeze_execution_bindings(self.view["source_report"]["path"])
        self.assertFalse(self.path.exists())

    def test_source_image_history_and_complete_provider_view_are_all_bound(self):
        view, baseline, record = self.create()
        for subject in ("runtime107", "unconnected105"):
            for field in ("source_report", "runtime_image", "linked_image",
                          "historical_image_frozen_monotonic_ns", "complete_provider_view_sha256"):
                changed = copy.deepcopy(record)
                row = changed["subjects"][subject]
                if field.endswith("sha256"):
                    row[field] = "0" * 64
                elif field.endswith("_ns"):
                    row[field] += 1
                else:
                    row[field]["sha256"] = "0" * 64
                self.path.write_bytes(self.provider.canonical_clock_bytes(changed))
                with self.subTest(subject=subject, field=field), self.assertRaises(AssertionError):
                    self.provider.clock_views(self.path, view, baseline, live=False)
        self.path.write_bytes(self.provider.canonical_clock_bytes(record))
        changed_view = dict(view, extra_unbound_property=True)
        with self.assertRaises(AssertionError):
            self.provider.clock_views(self.path, changed_view, baseline, live=False)

    def test_invalid_window_claims_missing_fields_and_json_duplicates_refused(self):
        view, baseline, record = self.create()
        mutations = [
            lambda r: r.update(binding_completed_monotonic_ns=0),
            lambda r: r.update(binding_completed_monotonic_ns=True),
            lambda r: r.update(binding_completed_monotonic_ns=r["binding_started_monotonic_ns"]),
            lambda r: r.update(historical_timestamps_compared_across_clock_domains=True),
            lambda r: r.update(original_reports_rewritten=True),
            lambda r: r.update(new_guest_executions=1),
            lambda r: r["subjects"].pop("unconnected105"),
            lambda r: r["producer"]["python"].update(sha256="0" * 64),
            lambda r: r["clock_domain"].update(boot_id="unknown"),
        ]
        for index, mutate in enumerate(mutations):
            changed = copy.deepcopy(record)
            mutate(changed)
            self.path.write_bytes(self.provider.canonical_clock_bytes(changed))
            with self.subTest(mutation=index), self.assertRaises((AssertionError, KeyError)):
                self.provider.clock_views(self.path, view, baseline, live=False)
        raw = self.provider.canonical_clock_bytes(record)
        for ending in (b', "schema":"duplicate"}', b', "extra":NaN}', b', "extra":1e9999}'):
            self.path.write_bytes(raw[:-1] + ending)
            with self.subTest(ending=ending), self.assertRaises((AssertionError, ValueError)):
                self.provider.clock_views(self.path, view, baseline, live=False)


    def test_attached_receipt_cannot_change_during_saved_replay(self):
        view, baseline, record = self.create()
        attached = self.provider.clock_views(self.path, view, baseline, live=False)
        self.path.write_bytes(self.path.read_bytes() + b"\n")
        for subject in attached:
            with self.subTest(count=subject["native_linked_object_count"]), self.assertRaises(AssertionError):
                self.provider.execution_freeze(subject)

    def test_unanchored_historical_view_is_never_an_execution_clock(self):
        for subject in (self.view, self.baseline):
            with self.subTest(count=subject["native_linked_object_count"]), self.assertRaises(KeyError):
                self.provider.execution_freeze(subject)

    def test_host_domain_reader_fails_closed_when_namespace_is_unobservable(self):
        if self.host_domain_observed:
            self.assertEqual(self.real_domain_reader(), self.domain)
        else:
            with self.assertRaises(FileNotFoundError):
                self.real_domain_reader()

    def test_live_clock_must_follow_completed_binding(self):
        view, baseline, record = self.create()
        for value in (record["binding_started_monotonic_ns"], record["binding_completed_monotonic_ns"]):
            with self.subTest(value=value), mock.patch.object(self.provider.time, "monotonic_ns", return_value=value):
                with self.assertRaises(AssertionError):
                    self.provider.clock_views(self.path, view, baseline, live=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
