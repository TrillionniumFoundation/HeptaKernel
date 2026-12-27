#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute CI command blocks against source-closure probes, without native builds.

The probe reports model the disjoint producer's path-to-digest source inventory.
The frozen TLS consumer rereads every prerequisite input at its own source root,
so a newly added current-checkout lock reproduces the original CI failure. No
compiler or kernel qualification is inferred from these routing controls.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
STANDALONE = ROOT / '.github/workflows/native-hia-tlscall.yml'
OWNED = ROOT / '.github/workflows/native-disk-init-tls-set.yml'
PREREQUISITES = 'Reproduce the unchanged kernel and disjoint producers'
TLSCALL = 'Reproduce two bridge and four full compilers and normal transport'
OWNED_BUILD = 'Rebuild the released ordinary, disjoint and TLS-call producers'
OWNED_SOURCE = 'Materialize the exact TLS-call prerequisite source closure'

PROBE = '''from pathlib import Path
import argparse, hashlib, json
p=argparse.ArgumentParser()
p.add_argument('--root',required=True)
p.add_argument('--output',required=True)
p.add_argument('--kernel-compiler-dir')
p.add_argument('--disjoint-compiler-dir')
p.add_argument('--candidate',action='store_true')
a=p.parse_args()
root=Path(__file__).resolve().parents[1]
kind=Path(__file__).stem
sha=lambda path:hashlib.sha256(path.read_bytes()).hexdigest()
report=dict(script_root=str(root),kind=kind,candidate=a.candidate)
if kind=='bootstrap_hia_link_disjoint':
    report['source_inputs']={str(path.relative_to(root)):sha(path)
        for path in sorted((root/'compatibility').glob('*toolchain-lock.json'))}
    report['kernel_report']=json.loads((Path(a.kernel_compiler_dir)/'report.json').read_bytes())
if kind=='bootstrap_hia_tlscall':
    original=json.loads((Path(a.disjoint_compiler_dir)/'report.json').read_bytes())
    observed={name:sha(root/name) for name in original['source_inputs']}
    if observed!=original['source_inputs']:
        raise ValueError('Frozen prerequisite source identity differs')
    report['source_inputs']=observed
    report['disjoint_report']=original
out=Path(a.output)
out.mkdir(parents=True,exist_ok=False)
(out/'report.json').write_text(json.dumps(report,sort_keys=True))
'''


def step(workflow, name):
    """Read the actual shell block without an optional YAML dependency."""
    lines = workflow.read_text().splitlines()
    marker = '      - name: ' + name
    if lines.count(marker) != 1:
        raise AssertionError('Expected one named workflow step: ' + name)
    start = lines.index(marker) + 1
    if lines[start] != '        run: |':
        raise AssertionError('Expected an unconditional literal run block')
    body = []
    for line in lines[start + 1:]:
        if line and not line.startswith('          '):
            break
        body.append(line[10:] if line else '')
    if not body:
        raise AssertionError('Empty workflow command block')
    return '\n'.join(body) + '\n'


class PrerequisiteSourceControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='heptakernel-tls-source-')
        self.addCleanup(self.temporary.cleanup)
        # Spaces also exercise the workflow's path and shell quoting.
        self.root = Path(self.temporary.name) / 'current checkout'
        self.frozen = self.root / 'build/tls-owned/tlscall-released-source/source'
        for root in (self.root, self.frozen):
            (root / 'tools').mkdir(parents=True)
            (root / 'compatibility/hia-tlscall').mkdir(parents=True)
            for name in ('bootstrap_hia', 'bootstrap_hia_kernel',
                         'bootstrap_hia_link_disjoint', 'bootstrap_hia_tlscall'):
                (root / 'tools' / (name + '.py')).write_text(PROBE)
            (root / 'compatibility/hia-kernel-toolchain-lock.json').write_text('kernel')
            (root / 'compatibility/hia-link-disjoint-toolchain-lock.json').write_text('disjoint')
            (root / 'compatibility/hia-tlscall/toolchain-lock.json').write_text('release')
        self.extra = self.root / 'compatibility/hia-irq-switch-toolchain-lock.json'
        self.extra.write_text('current checkout only')
        # The shell invokes the selected real Python; only compiler source files
        # are probes. This preserves -I/-S/-B and the actual workflow argv.
        binary = Path(self.temporary.name) / 'bin'
        binary.mkdir()
        (binary / 'python3').symlink_to(Path(sys.executable).resolve())
        self.environment = dict(os.environ, PATH=str(binary) + os.pathsep + os.environ.get('PATH', ''),
            GITHUB_WORKSPACE=str(self.root), TLSCALL_SOURCE_ROOT=str(self.frozen))

    def run_block(self, command, expected=0):
        result = subprocess.run(['/bin/sh', '-eu', '-c', command], cwd=self.root,
            env=self.environment, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result

    def report(self, path):
        return json.loads((self.root / path / 'report.json').read_bytes())

    def test_standalone_release_uses_frozen_prerequisites(self):
        self.run_block(step(STANDALONE, PREREQUISITES) + step(STANDALONE, TLSCALL))
        for name in ('tlscall-kernel', 'tlscall-disjoint', 'tlscall-producer'):
            self.assertEqual(self.report('build/' + name)['script_root'], str(self.frozen))
        report = self.report('build/tlscall-producer')
        self.assertNotIn(str(self.extra.relative_to(self.root)), report['source_inputs'])
        self.assertFalse(report['candidate'])

    def test_candidate_uses_current_prerequisite_closure(self):
        (self.root / 'compatibility/hia-tlscall/toolchain-lock.json').unlink()
        self.environment['TLSCALL_SOURCE_ROOT'] = str(self.root)
        self.run_block(step(STANDALONE, PREREQUISITES) + step(STANDALONE, TLSCALL))
        report = self.report('build/tlscall-producer')
        self.assertEqual(report['script_root'], str(self.root))
        self.assertIn(str(self.extra.relative_to(self.root)), report['source_inputs'])
        self.assertTrue(report['candidate'])

    def test_owned_build_uses_frozen_prerequisites_and_current_core(self):
        self.run_block(step(OWNED, OWNED_BUILD))
        self.assertEqual(self.report('build/tls-owned/core')['script_root'], str(self.root))
        for name in ('kernel', 'disjoint', 'tlscall'):
            self.assertEqual(self.report('build/tls-owned/' + name)['script_root'], str(self.frozen))
        # Existing current consumers validate every reported prerequisite input.
        # Unrelated new current locks do not enter the frozen producer's report.
        inputs = self.report('build/tls-owned/disjoint')['source_inputs']
        self.assertEqual(inputs, {name: hashlib.sha256((self.root / name).read_bytes()).hexdigest()
                                  for name in inputs})
        workflow = OWNED.read_text()
        self.assertLess(workflow.index('- name: ' + OWNED_SOURCE),
                        workflow.index('- name: ' + OWNED_BUILD))

    def test_original_mixed_roots_refuse_missing_frozen_lock(self):
        # Reproduce the old failure independently: current prerequisites are
        # handed to the frozen consumer. Success here would conceal the bug.
        self.run_block('python3 -I -S -B tools/bootstrap_hia_kernel.py '
                       '--root .toolchain/hepta-kernel --output build/tlscall-kernel\n'
                       'python3 -I -S -B tools/bootstrap_hia_link_disjoint.py '
                       '--root .toolchain/hepta-core --kernel-compiler-dir build/tlscall-kernel '
                       '--output build/tlscall-disjoint\n')
        result = self.run_block(step(STANDALONE, TLSCALL), expected=1)
        self.assertIn('FileNotFoundError', result.stderr)
        self.assertIn('hia-irq-switch-toolchain-lock.json', result.stderr)


if __name__ == '__main__':
    unittest.main()
