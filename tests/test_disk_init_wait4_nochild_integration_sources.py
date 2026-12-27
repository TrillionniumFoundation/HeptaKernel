#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source-only inverse and closed-runtime premise checks; no native execution."""
from __future__ import annotations
import ast
import collections
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_disk_init_wait4_nochild_runtime as author
import author_disk_init_wait4_nochild_guest as guest_author
import disk_init_wait4_nochild_guest_oracle as guest_oracle
import build_disk_init_wait4_nochild_runtime as image_owner
import run_disk_init_wait4_nochild_ci as ci


def function(source,name):
    text=source.decode();matches=[ast.get_source_segment(text,node) for node in ast.parse(text).body
                                 if isinstance(node,ast.FunctionDef) and node.name==name]
    assert len(matches)==1
    return matches[0]


class IntegrationSources(unittest.TestCase):
    def test_actual_default_boot_inverse_and_exclusive_metadata(self):
        result=author.check();self.assertTrue(result['complete_observer_inverse'])
        raw=author.BOOT.read_bytes();original=(ROOT/'arch/x86_64/disk_init_callback_dispatch_boot.S').read_bytes()
        self.assertEqual(raw.replace(author.NEW_CALL,author.OLD_CALL),original)
        self.assertEqual(raw.count(author.NEW_CALL),1)
        for descriptor in (3,17,101):
            selected=author.linker_bytes(descriptor)
            self.assertEqual(selected.replace(author.descriptor_pattern(descriptor).encode(),author.TOKEN.encode()),
                             author.LINKER.read_bytes())
            self.assertEqual(selected.count(b'.hia.uabi.wait4_nochild'),1)

    def test_complete_syscall_proof_inverse(self):
        original=(ROOT/'tools/check_disk_init_syscall_exit_stack.py').read_bytes()
        current=author.STACK.read_bytes()
        self.assertEqual(function(current,'bind_callback'),function(original,'bind_callback'))
        proof=function(current,'prove').replace('    author.check()\n','',1)
        begin=proof.index("    require(len(rows)==len(bound_objects)==102,")
        end=proof.index('    capture_release=bind_capture_lock(rows,policy)',begin)
        proof=proof[:begin]+proof[end:]
        for before,after in (
            ('str(path.resolve())','str(path.relative_to(ROOT))'),
            ('identity(Path(relative))','identity(ROOT/relative)'),
            ('str(Path(__file__).resolve())','str(Path(__file__).resolve().relative_to(ROOT))'),
            ('str(POLICY.resolve())','str(POLICY.relative_to(ROOT))'),
            ('heptakernel.disk-init-wait4-nochild-stack-proof.v1','heptakernel.disk-init-syscall-exit-stack-proof.v2'),
            ('heptakernel.disk-init-wait4-nochild-stack-proof.v2','heptakernel.disk-init-syscall-exit-stack-proof.v3')):
            proof=proof.replace(before,after)
        self.assertEqual(proof,function(original,'prove'))

    def test_complete_callback_proof_inverse(self):
        original=(ROOT/'tools/check_disk_init_callback_dispatch_stack.py').read_bytes()
        proof=function(author.CALLBACK.read_bytes(),'prove')
        for before,after in (
            ('str(path.resolve())','str(path.relative_to(ROOT))'),
            ('identity(Path(name))','identity(ROOT/name)'),
            ('str(POLICY.resolve())','str(POLICY.relative_to(ROOT))'),
            ('previous=selected_syscall.prove(executable,physical_binding,','previous=prior.prove(executable,physical_binding,')):
            proof=proof.replace(before,after)
        self.assertEqual(proof,function(original,'prove'))
        raw=author.CALLBACK.read_text()
        self.assertIn('load_policy,bind_restore=original.load_policy,original.bind_restore',raw)

    def test_complete_guest_observer_inverse(self):
        receipt=guest_author.check();self.assertEqual(receipt['original_assertion_count'],26)
        original=function(guest_author.ORIGINAL.read_bytes(),'observe')
        proof=function(guest_author.TARGET.read_bytes(),'observe')
        for before,after in reversed(guest_author.EDITS):proof=proof.replace(after,before)
        self.assertEqual(proof,original)

    def test_full_guest_options_and_return_classes(self):
        plans=guest_oracle.plans();self.assertEqual(len(plans),7)
        counts=collections.Counter(guest_oracle.byte_oracle.linux_result(row['rdi'],row['rdx'])
                                   for rows in plans.values() for row in rows)
        self.assertEqual(counts,{-10:92,-3:68,-22:52})
        self.assertEqual(sum(map(len,plans.values())),212)
        for rows in plans.values():self.assertTrue(all(row['nr']&0xffffffff==61 for row in rows))

    def test_complete_default_cohort_and_future_source_refusal(self):
        raw=image_owner.CLOSURE.read_bytes();self.assertEqual(hashlib.sha256(raw).hexdigest(),image_owner.CLOSURE_SHA)
        closure=json.loads(raw);self.assertEqual(closure['source_count'],554)
        for name,row in closure['files'].items():
            payload=ci.frozen_source_path(name).read_bytes()
            self.assertEqual((len(payload),hashlib.sha256(payload).hexdigest()),(row['bytes'],row['sha256']),name)
        # A changed production caller is rejected before any original module
        # import. No original or candidate source is edited by this control.
        first=next(iter(closure['files']))
        with tempfile.TemporaryDirectory(prefix='wait4-closed-source-') as directory:
            root=Path(directory);target=root/first;target.parent.mkdir(parents=True)
            target.write_bytes(ci.frozen_source_path(first).read_bytes()+b'\nchanged future source\n')
            with self.assertRaisesRegex(ValueError,'Original source cohort changed'):
                image_owner.configure(root)


if __name__=='__main__':unittest.main(verbosity=2)
