#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise original-root provider and execution-clock boundaries using Python data.

The fixtures reproduce the runtime105 -> runtime104 -> memory-source path
assertion with two byte-identical checkouts and real isolated subprocesses.
They contain no executable kernel, HIA compiler, native subject, or guest.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "original_provider_under_test", ROOT / "tools/disk_init_original_runtime_provider_v1.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)

LAYOUT = '''from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def source_paths():return [ROOT/'src/retained.hepta']
'''
MEMORY = '''import hashlib
from pathlib import Path
import disk_init_resource_layout as resource_layout
def verify_build(built):
    assert {str(path) for path in resource_layout.source_paths()}<=set(built['source_inputs'])
    for path,row in built['source_inputs'].items():
        raw=Path(path).read_bytes()
        assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
    assert not built.get('refuse'), 'original runtime104 recursive refusal'
'''
PREVIOUS = '''import json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_memory_build_support as memory
def verify(path):
    built=json.loads(Path(path).read_bytes())
    memory.verify_build(built['native'])
    return built
if __name__=='__main__':
    assert sys.argv[1]=='--verify-only'
    print(json.dumps(verify(sys.argv[2]),sort_keys=True))
'''
BUILDER = '''import hashlib,json,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_memory_commit_runtime_v1 as previous
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def verify(path):
    built=json.loads(Path(path).read_bytes())
    assert identity(built['baseline_report']['path'])==built['baseline_report']
    argv=[sys.executable,'-I','-S','-B',str(Path(previous.__file__).resolve()),
          '--verify-only',built['baseline_report']['path']]
    process=subprocess.run(argv,cwd=ROOT,capture_output=True,timeout=30)
    assert process.returncode==0 and not process.stderr,process.stderr.decode()
    for name,row in built['source_inputs'].items():
        assert identity(ROOT/name)==row
    for key in ('linked','image'):
        assert identity(built['executable'][key]['path'])==built['executable'][key]
    return built
'''
PROVIDER = '''import json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_user_entry_runtime_v1 as composition
def verify(path):
    built=composition.verify(path)
    view=dict(schema='heptakernel.disk-init-user-entry-runtime-provider.v1',
        provider='initial-user-entry-105',status='BUILT',native_linked_object_count=105,
        runtime_qualified=False,default_runtime_installed=False,guest_executions=0,
        full_linux_acceptance='HOLD',source_report=composition.identity(path),
        source_inputs=built['source_inputs'],executable=built['executable'],
        retained_baseline_report=built['baseline_report'],
        image_frozen_monotonic_ns=built['executable']['image_frozen_monotonic_ns'],
        native=dict(linked_object_count=105,object_paths=built['inventory_extension']['object_paths'],
                    object_sha256=built['inventory_extension']['object_sha256']),
        physical_binding=dict(symbols={'retained_symbol':4096}),
        memory_commit_binding=dict(retained_native_call_binding=dict(
            bridge=dict(target_symbol='native_disk_init_usercopy_frame'))))
    if built.get('mutate_report'):Path(path).write_bytes(b'changed report')
    if built.get('mutate_baseline'):Path(built['baseline_report']['path']).write_bytes(b'changed baseline')
    if built.get('mutate_image'):Path(built['executable']['image']['path']).write_bytes(b'changed image')
    if built.get('mutate_source'):(ROOT/'src/retained.hepta').write_bytes(b'changed source')
    if built.get('wrong_clock'):view['image_frozen_monotonic_ns']+=1
    if built.get('wrong_count'):view['native_linked_object_count']=109
    if built.get('stderr'):print('unexpected reader diagnostic',file=sys.stderr)
    return view
'''
SOURCES = {
    "tools/disk_init_resource_layout.py": LAYOUT,
    "tests/disk_init_memory_build_support.py": MEMORY,
    "tools/build_disk_init_memory_commit_runtime_v1.py": PREVIOUS,
    reader.BUILDER: BUILDER,
    "src/retained.hepta": "explicit synthetic retained source\n",
}


def clock_namespace(current_provider):
    """Execute the real clock functions and unconnected route, without imports."""
    source = ROOT / "tools/disk_init_umask_runtime109_provider_v1.py"
    tree = ast.parse(source.read_bytes())
    names = {"unconnected", "clock_pairs", "clock_constant", "clock_json", "canonical_clock_bytes",
             "validate_clock_domain", "clock_domain", "clock_subject", "validate_execution_clock_shape",
             "validate_execution_clock", "freeze_execution_bindings", "read_execution_clock",
             "clock_views", "execution_views", "execution_freeze", "require_live_execution",
             "clock_source_binding"}
    selected = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    assert {node.name for node in selected} == names
    def forbidden(*args, **kwargs):
        raise AssertionError("Current-checkout predecessor.verify must not run")
    namespace = dict(__file__=str(source), ROOT=ROOT, Path=Path, hashlib=hashlib, json=json,
        os=__import__("os"), re=__import__("re"), sys=sys, time=time, identity=reader.identity,
        SCHEMA="heptakernel.disk-init-umask-runtime109-provider.v1",
        CLOCK_SCHEMA="heptakernel.runtime109-execution-clock.v1",
        original_provider=reader,
        predecessor=types.SimpleNamespace(SCHEMA=reader.VIEW_SCHEMA,
            __file__=str(current_provider), verify=forbidden),
        composition=types.SimpleNamespace(author=types.SimpleNamespace(
            EXPORT="fixture_umask_route", BOOT_EXPORT="fixture_umask_boot",
            FRAME_EXPORT="fixture_umask_frame", OWNER_EXPORT="fixture_umask_owner")))
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(source), "exec"), namespace)
    return namespace


class OriginalProviderTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-provider-boundary-test-")
        self.root = Path(self.temporary.name)
        self.original, self.current = self.root / "original", self.root / "current"
        for root in (self.original, self.current):
            for name, text in {**SOURCES, reader.PROVIDER: PROVIDER}.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
        self.linked, self.image = self.root / "guest.elf", self.root / "guest32.elf"
        self.linked.write_bytes(b"synthetic non-executable ELF64 metadata")
        self.image.write_bytes(b"synthetic non-executable ELF32 metadata")
        source = reader.identity(self.original / "src/retained.hepta")
        self.previous_path = self.root / "runtime104.json"
        self.previous = dict(native=dict(source_inputs={source["path"]: source}))
        self.previous_path.write_bytes(reader.encoded(self.previous))
        self.report_path = self.root / "runtime105.json"
        self.built = dict(schema=reader.BUILD_SCHEMA, status="BUILT", native_linked_object_count=105,
            runtime_qualified=False, default_runtime_installed=False, full_linux_acceptance="HOLD",
            hia_compiler_invocations=0, new_native_calls=0, guest_executions=0,
            tools=dict(python=reader.identity(sys.executable)),
            source_inputs={name: reader.identity(self.original / name) for name in SOURCES},
            executable=dict(linked=reader.identity(self.linked), image=reader.identity(self.image),
                            image_frozen_monotonic_ns=5291179067774),
            inventory_extension=dict(object_paths=["synthetic-object-" + str(i) for i in range(105)],
                                     object_sha256=["0" * 64] * 105),
            baseline_report=reader.identity(self.previous_path))
        self.write_report()

    def tearDown(self):
        self.temporary.cleanup()

    def write_report(self):
        self.report_path.write_bytes(reader.encoded(self.built))

    def invoke(self, current=None):
        return reader.provider_view(self.report_path, (current or self.current) / reader.PROVIDER)

    def test_actual_cross_root_recursive_failure_then_original_provider_passes(self):
        code = '''import importlib,sys
from pathlib import Path
root=Path(sys.argv[1]);sys.path[:0]=[str(root/'tools'),str(root/'tests')]
module=importlib.import_module('disk_init_user_entry_runtime_provider_v1')
module.verify(sys.argv[2])
'''
        failed = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", code,
                                 str(self.current), str(self.report_path)],
                                capture_output=True, check=False)
        self.assertEqual(failed.returncode, 1)
        self.assertIn(b"resource_layout.source_paths()", failed.stderr)
        self.assertIn(str(self.current).encode(), failed.stderr)
        before = self.report_path.read_bytes()
        view, receipt = self.invoke()
        self.assertEqual(view["source_report"], reader.identity(self.report_path))
        self.assertEqual(receipt["original_source_root"], str(self.original))
        self.assertTrue(receipt["complete_original_recursive_provider"])
        self.assertFalse(receipt["original_reports_rewritten"])
        self.assertEqual(receipt["historical_image_frozen_monotonic_ns"], 5291179067774)
        self.assertEqual(self.report_path.read_bytes(), before)
        self.assertEqual(self.invoke(), (view, receipt))

    def test_same_root_returns_the_same_original_view(self):
        cross, _ = self.invoke()
        same, receipt = self.invoke(self.original)
        self.assertEqual(cross, same)
        self.assertEqual(receipt["original_provider"], receipt["current_provider"])

    def test_provider_outside_build_closure_is_separately_bound(self):
        _, receipt = self.invoke()
        self.assertFalse(receipt["provider_in_build_source_inputs"])
        self.assertTrue(receipt["provider_content_matches_current"])
        self.assertEqual(receipt["repository_imports"][receipt["original_provider"]["path"]], receipt["original_provider"])

    def test_provider_in_build_closure_remains_bound(self):
        self.built["source_inputs"][reader.PROVIDER] = reader.identity(self.original / reader.PROVIDER)
        self.write_report()
        _, receipt = self.invoke()
        self.assertTrue(receipt["provider_in_build_source_inputs"])

    def test_foreign_source_path_is_rejected_for_identical_bytes(self):
        self.built["source_inputs"]["src/retained.hepta"] = reader.identity(self.current / "src/retained.hepta")
        self.write_report()
        with self.assertRaisesRegex(ValueError, "another root"):
            self.invoke()

    def test_source_path_with_parent_component_is_rejected(self):
        self.built["source_inputs"]["src/../src/retained.hepta"] = self.built["source_inputs"].pop("src/retained.hepta")
        self.write_report()
        with self.assertRaisesRegex(ValueError, "source-relative"):
            self.invoke()

    def test_missing_original_builder_receipt_is_rejected(self):
        del self.built["source_inputs"][reader.BUILDER]
        self.write_report()
        with self.assertRaisesRegex(ValueError, "reader is absent"):
            self.invoke()

    def test_changed_original_source_is_rejected(self):
        (self.original / "src/retained.hepta").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "source identity changed"):
            self.invoke()

    def test_changed_current_provider_is_rejected(self):
        (self.current / reader.PROVIDER).write_text(PROVIDER + "\n# changed\n")
        with self.assertRaisesRegex(ValueError, "provider bytes differ"):
            self.invoke()

    def test_changed_original_provider_is_rejected(self):
        (self.original / reader.PROVIDER).write_text(PROVIDER + "\n# changed\n")
        with self.assertRaisesRegex(ValueError, "provider bytes differ"):
            self.invoke()

    def test_interpreter_identity_is_rechecked(self):
        self.built["tools"]["python"]["sha256"] = "0" * 64
        self.write_report()
        with self.assertRaisesRegex(ValueError, "interpreter identity"):
            self.invoke()


    def test_original_recursive_refusal_is_preserved(self):
        self.previous["native"]["refuse"] = True
        self.previous_path.write_bytes(reader.encoded(self.previous))
        self.built["baseline_report"] = reader.identity(self.previous_path)
        self.write_report()
        with self.assertRaisesRegex(ValueError, "original runtime104 recursive refusal"):
            self.invoke()


    def test_retained_report_change_during_readback_is_rejected(self):
        self.built["mutate_baseline"] = True
        self.write_report()
        with self.assertRaisesRegex(ValueError, "Original input changed: baseline_report"):
            self.invoke()

    def test_module_aliases_keep_the_same_saved_source_identity(self):
        alias = "\nimport time\nsys.modules['private_alias_'+str(time.monotonic_ns())]=composition\n"
        for root in (self.original, self.current):
            (root / reader.PROVIDER).write_text(PROVIDER + alias)
        first = self.invoke()
        self.assertEqual(self.invoke(), first)

    def test_image_changed_before_readback_is_rejected(self):
        self.image.write_bytes(b"damaged original image")
        with self.assertRaisesRegex(ValueError, "image identity changed"):
            self.invoke()

    def test_image_change_during_readback_is_rejected(self):
        self.built["mutate_image"] = True
        self.write_report()
        with self.assertRaisesRegex(ValueError, "Original input changed: image"):
            self.invoke()

    def test_report_change_during_readback_is_rejected(self):
        self.built["mutate_report"] = True
        self.write_report()
        with self.assertRaisesRegex(ValueError, "Original input changed: source_report"):
            self.invoke()

    def test_source_change_during_readback_is_rejected(self):
        self.built["mutate_source"] = True
        self.write_report()
        with self.assertRaisesRegex(ValueError, "Original source changed"):
            self.invoke()

    def test_historical_clock_cannot_be_rewritten_by_provider(self):
        self.built["wrong_clock"] = True
        self.write_report()
        with self.assertRaisesRegex(ValueError, "historical clock"):
            self.invoke()

    def test_105_cannot_be_relabeled_as_109(self):
        self.built["wrong_count"] = True
        self.write_report()
        with self.assertRaisesRegex(ValueError, "another runtime"):
            self.invoke()

    def test_unexpected_reader_stderr_is_not_ignored(self):
        self.built["stderr"] = True
        self.write_report()
        with self.assertRaisesRegex(ValueError, "unexpected reader diagnostic"):
            self.invoke()

    def test_original_repository_import_outside_source_closure_is_rejected(self):
        for root in (self.original, self.current):
            (root / "tools/unlisted_provider_dependency.py").write_text("value=1\n")
            (root / reader.PROVIDER).write_text(PROVIDER + "\nimport unlisted_provider_dependency\n")
        with self.assertRaisesRegex(ValueError, "Unbound original repository import"):
            self.invoke()

    def test_duplicate_report_json_fields_are_rejected(self):
        raw = self.report_path.read_bytes()
        self.report_path.write_bytes(b'{"schema":"duplicate",' + raw[1:])
        with self.assertRaisesRegex(ValueError, "Duplicate provider JSON key"):
            self.invoke()

    def test_existing_clock_source_derivation_is_unchanged(self):
        namespace = clock_namespace(self.current / reader.PROVIDER)
        proof = namespace["clock_source_binding"]()
        self.assertTrue(proof["complete_clock_functions_inverse"])
        self.assertFalse(proof["historical_timestamps_rewritten"])

    def prepare_clock(self):
        namespace = clock_namespace(self.current / reader.PROVIDER)
        report109 = self.root / "runtime109.json"
        linked109, image109 = self.root / "umask.elf", self.root / "umask32.elf"
        report109.write_bytes(b"synthetic runtime109 report")
        linked109.write_bytes(b"synthetic runtime109 ELF64")
        image109.write_bytes(b"synthetic runtime109 ELF32")
        view = dict(schema=namespace["SCHEMA"], native_linked_object_count=109,
            source_report=reader.identity(report109), retained_baseline_report=reader.identity(self.report_path),
            executable=dict(linked=reader.identity(linked109), image=reader.identity(image109)),
            image_frozen_monotonic_ns=7)
        namespace["verify"] = lambda path: copy.deepcopy(view)
        return namespace, report109

    def test_real_clock_consumer_uses_original_provider_and_saved_receipt(self):
        namespace, report109 = self.prepare_clock()
        view, baseline, clock = namespace["freeze_execution_bindings"](report109)
        self.assertEqual(baseline["image_frozen_monotonic_ns"], 5291179067774)
        self.assertEqual(baseline["original_provider_readback"]["original_source_root"], str(self.original))
        self.assertEqual(clock["subjects"]["unconnected105"]["historical_image_frozen_monotonic_ns"],
                         5291179067774)
        clock_path = self.root / "execution-clock.json"
        clock_path.write_bytes(namespace["canonical_clock_bytes"](clock))
        live = namespace["clock_views"](clock_path, view, baseline, live=True)
        self.assertEqual(namespace["require_live_execution"](live[0]),
                         namespace["require_live_execution"](live[1]))
        saved = namespace["execution_views"](report109, clock_path, live=False)
        self.assertEqual(saved, live)
        self.assertEqual(self.built["executable"]["image_frozen_monotonic_ns"], 5291179067774)

    def test_clock_rejects_changed_original_reader_binding(self):
        namespace, report109 = self.prepare_clock()
        view, baseline, clock = namespace["freeze_execution_bindings"](report109)
        changed = copy.deepcopy(baseline)
        changed["original_provider_readback"]["original_source_root"] = str(self.current)
        with self.assertRaises(AssertionError):
            namespace["validate_execution_clock"](clock, view, changed)

    def test_saved_clock_does_not_issue_a_new_epoch(self):
        namespace, report109 = self.prepare_clock()
        view, baseline, clock = namespace["freeze_execution_bindings"](report109)
        clock_path = self.root / "execution-clock.json"
        clock_path.write_bytes(namespace["canonical_clock_bytes"](clock))
        def forbidden():
            raise AssertionError("Saved replay must not sample a new clock domain")
        namespace["clock_domain"] = forbidden
        before = clock_path.read_bytes()
        saved = namespace["execution_views"](report109, clock_path, live=False)
        self.assertEqual(saved[0]["execution_clock"]["record"], clock)
        self.assertEqual(clock_path.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
