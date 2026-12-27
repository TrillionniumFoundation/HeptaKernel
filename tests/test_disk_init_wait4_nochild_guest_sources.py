#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce the observed mixed-root failure without native calls or guests."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import run_disk_init_wait4_nochild_ci as ci


def identity(path):
    raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


class OriginalGuestSourceDomains(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(prefix='wait4-observer-sources-')
        self.addCleanup(temporary.cleanup);self.root=Path(temporary.name)
        self.baseline=self.root/'baseline';self.baseline.mkdir()
        closure=json.loads((ROOT/'compatibility/disk-init-wait4-nochild-default101-source-closure.json').read_bytes())
        self.before={}
        for name,row in closure['files'].items():
            raw=ci.frozen_source_path(name).read_bytes();target=self.baseline/name;target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(raw);self.before[name]=identity(target)
            self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),(row['bytes'],row['sha256']))
        # This is the separately pinned earlier repair, and does not add a
        # producer input to the exact554 source map.
        fixture=self.baseline/'tests/fixtures/x86_ext2_vfs_bridge.S';fixture.parent.mkdir(exist_ok=True)
        fixture.write_bytes((ROOT/'tests/fixtures/x86_ext2_vfs_bridge.S').read_bytes())
        receipts={}
        for name in ('original','candidate'):
            folder=self.root/(name+'-evidence');folder.mkdir()
            path=folder/'report.json';path.write_text(json.dumps({'output':str(folder)}))
            receipts[name]=identity(path)
        folder=self.root/'image-evidence';folder.mkdir();self.image=folder/'report.json'
        # Synthetic input documents are used only for source/output admission.
        # No producer verifier, HIA compiler, native entry or QEMU is invoked.
        self.image.write_text(json.dumps(dict(schema='heptakernel.disk-init-wait4-nochild-default101-image.v1',
            baseline_repository=str(self.baseline),candidate_repository=str(ROOT),inputs=receipts,
            source_inputs={row['path']:row for row in self.before.values()})))
        self.output=self.root/'guest';self.observer=self.root/'observer'

    def child(self,body):
        prefix='''from pathlib import Path
import json,sys
ROOT=Path(%r);baseline=Path(%r);image=Path(%r);output=Path(%r);observer=Path(%r)
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_wait4_nochild_guest_sources as subject
'''%(str(ROOT),str(self.baseline),str(self.image),str(self.output),str(self.observer))
        run=subprocess.run([sys.executable,'-I','-S','-B','-c',prefix+body],capture_output=True,text=True,timeout=90)
        self.assertEqual(run.returncode,0,run.stdout+'\n'+run.stderr)
        self.assertEqual({name:identity(self.baseline/name) for name in self.before},self.before)
        self.assertEqual(len(self.before),554)
        return json.loads(run.stdout.splitlines()[-1])

    def test_prior_mixed_roots_fail_the_unchanged_original_open_assertion(self):
        observed=self.child('''import build_disk_init_wait4_nochild_runtime as image_owner
image_owner.configure(baseline)
import test_disk_init_wait4_nochild_guest as guest
guest.import_observers()
import disk_init_runtime_open_profile as profile
frame=profile.selection.frame_candidate
assert frame.frame.ABI != frame.ORIGINAL_ABI
assert frame.frame.ABI.is_relative_to(baseline) and frame.ORIGINAL_ABI.is_relative_to(ROOT)
try:profile.selected()
except AssertionError:pass
else:raise AssertionError('The original mixed-root guard did not run')
print(json.dumps({'original_assertion_refused':True,'new_guest_boots':0}))
''')
        self.assertTrue(observed['original_assertion_refused'])

    def test_complete_independent_original_domain_keeps_abis_and_oracles_unchanged(self):
        observed=self.child('''domains,receipt=subject.prepare(image,output,observer)
assert receipt['observer_source_count']==len(receipt['files'])==610
assert receipt['extra_observer_source_count']==55 and receipt['baseline_writes']==0
domains.install()
import test_disk_init_wait4_nochild_guest as guest
modules=guest.import_observers()
import disk_init_runtime_open_profile as profile
frame=profile.selection.frame_candidate
before=(frame.frame.ROOT,frame.frame.ABI,frame.frame.author.ABI,dict(frame.frame.author.PROVIDERS),profile.selection.ACTIVE)
binding=subject.original_open_profile(domains)
assert binding['selection']['profile']=='frozen-open'
assert frame.frame.ABI==frame.ORIGINAL_ABI==observer/'compatibility/disk-init-usercopy-frame-abi.json'
sources,derivations=guest.source_binding(json.loads(image.read_bytes()),modules,domains)
assert len(derivations)==15 and guest.support.disk.USER_PROGRAM_TEMPLATE==observer/subject.FIXTURE
assert (frame.frame.ROOT,frame.frame.ABI,frame.frame.author.ABI,dict(frame.frame.author.PROVIDERS),profile.selection.ACTIVE)==before
for path in sources:subject.capture_path(json.loads(image.read_bytes()),path,observer)
loaded=domains.verify();assert loaded['disk_init_usercopy_frame_build_support']['domain_source'].startswith('observer/')
assert loaded['disk_init_open_normalized_frame_binding']['domain_source'].startswith('observer/')
domains.uninstall();print(json.dumps({'original_roots_preserved':True,'source_files':len(receipt['files']),'new_guest_boots':0}))
''')
        self.assertTrue(observed['original_roots_preserved']);self.assertEqual(observed['source_files'],610)

    def test_changed_extra_oracle_and_fixture_are_rejected(self):
        observed=self.child('''domains,receipt=subject.prepare(image,output,observer)
refused=[]
for name in ['tests/disk_init_runtime_open_profile.py',subject.FIXTURE]:
 path=observer/name;raw=path.read_bytes();path.write_bytes(bytes([raw[0]^1])+raw[1:])
 try:domains.verify()
 except ValueError:refused.append(name)
 else:raise AssertionError('Changed original input was accepted')
 path.write_bytes(raw)
domains.verify();print(json.dumps({'rejected_inputs':len(refused),'new_guest_boots':0}))
''')
        self.assertEqual(observed['rejected_inputs'],2)

    def test_preloaded_original_module_from_another_root_is_rejected(self):
        observed=self.child('''import disk_init_usercopy_frame_build_support as foreign
assert foreign.ROOT==ROOT
domains,receipt=subject.prepare(image,output,observer)
try:domains.install()
except ValueError:pass
else:raise AssertionError('A preloaded original module escaped its source domain')
assert foreign.ROOT==ROOT
print(json.dumps({'preloaded_foreign_original_refused':True,'new_guest_boots':0}))
''')
        self.assertTrue(observed['preloaded_foreign_original_refused'])

    def test_readback_requires_the_original_observer_tree_without_recreating_it(self):
        observed=self.child('''try:subject.prepare(image,output,observer,create=False)
except ValueError as error:assert 'missing' in str(error)
else:raise AssertionError('Readback recreated missing original sources')
assert not observer.exists() and not output.exists()
print(json.dumps({'missing_observer_refused_without_write':True,'new_guest_boots':0}))
''')
        self.assertTrue(observed['missing_observer_refused_without_write'])

    def test_source_and_evidence_overlap_is_refused_before_first_write(self):
        observed=self.child('''refused=[]
for target,mirror in [(baseline/'new-output',observer),(output,baseline/'new-observer'),
                      (image.parent/'new-output',observer),(observer/'new-output',observer),
                      (output,image.parent/'new-observer'),(ROOT/'tests/new-output',observer),
                      (output,ROOT/'tools/new-observer')]:
 try:subject.admit(image,target,mirror)
 except ValueError:refused.append(str(target))
 else:raise AssertionError('Protected source or evidence overlap was accepted')
assert not observer.exists() and not output.exists()
assert not (baseline/'new-output').exists() and not (baseline/'new-observer').exists()
print(json.dumps({'refused_overlaps':len(refused),'new_guest_boots':0}))
''')
        self.assertEqual(observed['refused_overlaps'],7)

    def test_existing_ci_build_siblings_are_admitted_without_writing_source(self):
        observed=self.child('''target=ROOT/'build/source-only-admission/guest'
mirror=ROOT/'build/source-only-admission/guest-observer-repository'
subject.admit(image,target,mirror)
assert not target.exists() and not mirror.exists()
print(json.dumps({'ci_build_siblings_admitted_without_write':True,'new_guest_boots':0}))
''')
        self.assertTrue(observed['ci_build_siblings_admitted_without_write'])


if __name__=='__main__':unittest.main(verbosity=2)
