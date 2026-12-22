#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Light contract controls only; never invokes a HIA producer or a guest."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import ext2_dir_cpl3_ci as ci

class WorkflowControls(unittest.TestCase):
    def test_complete_retained_programs(self):
        row=ci.check_contract()
        self.assertEqual(row['compiler_profiles'],7)
        self.assertEqual(set(row['retained_programs']),{'logger','qemu','readback','archive'})
        self.assertTrue(all(x['complete_inverse'] for x in row['retained_programs'].values()))
        self.assertFalse(row['hosted_execution_claimed'])

    def test_capture_uses_real_kernel_source_and_base(self):
        command=next(x['argv'] for x in ci.check_contract()['commands'] if x['stage']=='capture-bootstrap')
        self.assertEqual(command[command.index('--root')+1],'.toolchain/ext2-dir-cpl3-kernel')
        self.assertEqual(command[command.index('--base-compiler-dir')+1],ci.PREFIX+'/compilers/kernel')
        self.assertNotIn('--qualification-only',command)
        self.assertNotIn('--candidate',command)
        self.assertEqual(ci.literal_flags(ROOT/'tools/bootstrap_hia_syscall_capture.py'),
                         {'--root','--base-compiler-dir','--output','--qualification-only'})

    def test_existing_graph_and_saved_interfaces(self):
        commands={x['stage']:x['argv'] for x in ci.check_contract()['commands']}
        graph=commands['cpl3-graph']
        self.assertEqual(graph[4],'tests/ext2_dir_owned_count_budget_cpl3_build.py')
        self.assertEqual(graph[graph.index('--entry-report')+1],ci.PREFIX+'/entry/report.json')
        fresh,saved=commands['cpl3-guests'],commands['cpl3-saved']
        self.assertNotIn('--cases',fresh);self.assertNotIn('--boards',fresh)
        self.assertEqual(saved[5:],['--verify-only',ci.PREFIX+'/native/report.json','--output',ci.PREFIX+'/saved'])
        self.assertEqual(ci.check_contract()['planned_fresh_guests'],16)

    def test_source_union_covers_existing_consumers_and_producers(self):
        sources=set(ci.source_paths())
        self.assertTrue(all(p.is_file() and p.is_relative_to(ROOT) for p in sources))
        sys.path.insert(0,str(ROOT/'tests'))
        import test_ext2_dir_owned_count_budget_cpl3 as runner
        self.assertTrue(set(runner.source_paths())<=sources)
        self.assertTrue({ROOT/'tools'/(n+'.py') for n in ci.PRODUCERS}<=sources)
        self.assertIn(ci.BASELINE,sources)
        self.assertIn(ROOT/ci.CAPSULE/'raw-evidence.tar.xz.part-02',sources)

    def test_all_actual_run_blocks_parse_in_bash(self):
        with tempfile.TemporaryDirectory() as directory:
            for i,step in enumerate(ci.steps(ci.WORKFLOW.read_text()).values()):
                if '        run: |\n' not in step:continue
                path=Path(directory)/(str(i)+'.sh');path.write_text(ci.body(step))
                result=subprocess.run(['bash','-n',str(path)],capture_output=True)
                self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))

    def test_whole_capsule_and_archive_guards_are_retained(self):
        qemu=ci.program('qemu');archive=ci.program('archive')
        self.assertIn("assert seen==set(files)|{'manifest.json'}",qemu)
        self.assertIn("assert len(selected)==171",qemu)
        self.assertIn("assert manifest['file_count']==len(files)==1503",qemu)
        self.assertIn('inventory() == rows',archive)
        self.assertIn('not Path(target).is_absolute()',archive)
        self.assertIn('member.mode==row',qemu)

    def test_observed_gate_mutations_are_rejected(self):
        source=ci.WORKFLOW.read_text()
        for old,new in (
            ('assert len(selected)==171','assert len(selected)>0'),
            ('assert seen == set(expected) | {"manifest.json"} and inventory() == rows','assert True'),
            ('--kill-after=30s','--kill-after=31s'),
            ('--entry-report '+ci.PREFIX+'/entry/report.json','--entry-report /unrelated/report.json')):
            changed=source.replace(old,new,1)
            self.assertNotEqual(changed,source)
            with self.assertRaises(AssertionError):ci.check_contract(changed)

if __name__=='__main__':
    assert __debug__ and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    unittest.main(verbosity=2)
