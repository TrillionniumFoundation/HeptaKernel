#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent machine-stack fixtures; these are never HIA/runtime evidence."""
from __future__ import annotations
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]


class OwnerStackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        supplied=os.environ.get('HEPTA_OWNER_STACK_TEST_ARTIFACT_ROOT')
        cls.temporary=None if supplied else tempfile.TemporaryDirectory(prefix='owner-stack-fixtures-')
        cls.output=Path(supplied or cls.temporary.name)
        if supplied:
            cls.output.mkdir(parents=True,exist_ok=False)
        cls.checker_root=Path(os.environ.get('HEPTA_OWNER_STACK_BASELINE_ROOT',str(ROOT)))
        cls.inspector_path=ROOT/'tools/inspect_x86_owner_current_frame_stack.py'
        spec=importlib.util.spec_from_file_location('_owner_fixture_inspector',cls.inspector_path)
        cls.inspector=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.inspector)
        cls.cc=shutil.which('cc')
        if not cls.cc:
            raise unittest.SkipTest('C assembler unavailable')
        cls.owner_source=ROOT/'tests/fixtures/x86_owner_stack_test_only.S'
        cls.irq_source=ROOT/'tests/fixtures/x86_owner_raw_irq_stack_test_only.S'
        cls.original=cls.owner_source.read_text()
        cls.records=[]
        cls.input_identities={str(p):cls.inspector.identity(p) for p in
            (cls.owner_source,cls.irq_source,cls.inspector_path,Path(__file__),Path(cls.cc).resolve())}
        cls.irq=cls.assemble('irq-fixture',cls.irq_source.read_text())

    @classmethod
    def tearDownClass(cls):
        for p,row in cls.input_identities.items():
            if cls.inspector.identity(p)!=row:
                raise AssertionError('fixture/checker/tool source changed')
        report=dict(schema='heptakernel.owner-stack-machine-fixtures.v1',
            scope='Synthetic hand-written GNU assembly only; no qualified HIA object or guest claim',
            cases=cls.records,case_count=len(cls.records),inputs=cls.input_identities,
            qualified_hia_owner_objects_verified=0,target_executions=0,guest_executions=0,
            all_inputs_reread=True)
        (cls.output/'unit-result.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
        if cls.temporary:
            cls.temporary.cleanup()

    @classmethod
    def assemble(cls,name,text):
        path=cls.output/(name+'.S')
        obj=cls.output/(name+'.o')
        path.write_text(text)
        command=[cls.cc,'-m64','-c','-nostdlib','-fno-pie',str(path),'-o',str(obj)]
        result=subprocess.run(command,capture_output=True,timeout=30)
        if result.returncode or result.stderr:
            raise AssertionError(result.stderr.decode(errors='replace'))
        (cls.output/(name+'-assemble.json')).write_text(json.dumps(dict(command=command,
            source=cls.inspector.identity(path),object=cls.inspector.identity(obj)),indent=2)+'\n')
        return obj

    def inspect(self,name,text):
        obj=self.assemble(name,text)
        return self.inspector.inspect(obj,self.irq,self.checker_root,
            self.inspector.identity(obj)['sha256'],self.inspector.identity(self.irq)['sha256'])

    def test_independent_stack_arithmetic(self):
        proof=self.inspect('baseline',self.original)
        actual={name:row['including_external_call_bytes'] for name,row in proof['owner']['roots'].items()}
        self.assertEqual(actual,dict(f19=1200,f21=1168,f26=1184,f27=1200))
        self.records.append(dict(name='independent-stack-arithmetic',status='PASS',actual=actual))

    def test_existing_seven_complete_object_controls(self):
        owner=self.assemble('seven-controls-owner',self.original)
        command=[shutil.which('python3'),'{}'.format(ROOT/'tests/x86_owner_current_frame_stack_controls.py'),
            '--owner-object',str(owner),'--owner-sha256',self.inspector.identity(owner)['sha256'],
            '--irq-object',str(self.irq),'--irq-sha256',self.inspector.identity(self.irq)['sha256'],
            '--checker-root',str(self.checker_root),'--inspector',str(self.inspector_path),
            '--output',str(self.output/'seven-controls')]
        result=subprocess.run(command,capture_output=True,text=True,timeout=60)
        self.assertEqual(result.returncode,0,result.stderr+result.stdout)
        report=json.loads((self.output/'seven-controls/report.json').read_bytes())
        self.assertEqual(report['control_count'],7)
        self.records.append(dict(name='seven-complete-object-controls',status='PASS',command=command,
            report=self.inspector.identity(self.output/'seven-controls/report.json')))

    def test_balanced_loop_has_finite_bound(self):
        insert=' movq $2,%rax\n.Lbalanced:\n subq $16,%rsp\n addq $16,%rsp\n subq $1,%rax\n jne .Lbalanced\n'
        proof=self.inspect('balanced-loop',self.original.replace(' leave\n ret\n',insert+' leave\n ret\n',1))
        actual={name:row['including_external_call_bytes'] for name,row in proof['owner']['roots'].items()}
        self.assertEqual(actual,dict(f19=1216,f21=1184,f26=1200,f27=1216))
        self.records.append(dict(name='balanced-loop',status='PASS',actual=actual))


CASES={
 'lock_width':(' lock cmpxchgq %rcx,(%rdx)',' lock cmpxchgl %ecx,(%rdx)','unmodeled locked instruction'),
 'lock_address':(' lock cmpxchgq %rcx,(%rdx)',' lock cmpxchgq %rcx,(%rbp)','unmodeled locked instruction'),
 'interior_call':(' subq $144,%rsp\n call fixture_inner',' subq $144,%rsp\n call fixture_inner+1',
                   'native target lacks supported frame entry'),
 'interior_branch':(' leave\n ret\n',' jmp fixture_inner+2\n leave\n ret\n',
                     'control target is not an instruction boundary'),
 'recursive_call':(' leave\n ret\n',' call fixture_inner\n leave\n ret\n','recursive call graph'),
 'unequal_cfg_merge':(' leave\n ret\n',' testq %rax,%rax\n jz .Lmerge\n subq $16,%rsp\n.Lmerge:\n leave\n ret\n',
                       'inconsistent stack at CFG merge'),
 'growing_loop':(' leave\n ret\n',' movq $2,%rax\n.Lgrowing:\n subq $16,%rsp\n subq $1,%rax\n jne .Lgrowing\n leave\n ret\n',
                  'inconsistent stack at CFG merge'),
 'saved_frame_overwrite':(' leave\n ret\n',' movq %rax,(%rbp)\n leave\n ret\n',
                          'local write can overwrite saved frame pointer'),
 'unbalanced_return':(' leave\n ret\n',' nop\n ret\n','unbalanced or unsupported return'),
 'dynamic_stack_write':(' leave\n ret\n',' movq %rdx,%rsp\n leave\n ret\n','unmodeled stack pointer mutation'),
}


def negative(name,before,after,error):
    def test(self):
        with self.assertRaisesRegex(ValueError,error):
            self.inspect(name,self.original.replace(before,after,1))
        self.records.append(dict(name=name,status='PASS',expected_refusal=error))
    return test


for _name,(_before,_after,_error) in CASES.items():
    setattr(OwnerStackTests,'test_'+_name,negative(_name,_before,_after,_error))


if __name__=='__main__':
    unittest.main()
