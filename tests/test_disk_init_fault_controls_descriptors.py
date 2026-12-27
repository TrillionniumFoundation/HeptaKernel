#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic descriptor evidence controls; no native execution credit."""
import collections,copy,gzip,json,sys,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_descriptor_support as oracle
import disk_init_fault_controls_descriptors_trace as trace
import disk_init_fault_controls_descriptors_support as support
import test_host_disk_init_fault_controls_descriptors as runner

def row_for(case):
    label,before,wanted,lengths=case
    after=oracle.expected_roots(before[0],before[2]) if wanted==0 else before
    return dict(label=label,status=wanted,root_lengths=lengths,
        inputs_sha256=[trace.sha(v) for v in before],outputs_sha256=[trace.sha(v) for v in after],
        before_hex=[v.hex() for v in before],after_hex=[v.hex() for v in after],
        allocation_ranges=[[0x10000+i*0x10000,0x10000+i*0x10000+n+64] for i,n in enumerate(trace.ROOT_BYTES)])

class DescriptorEvidenceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.cases=list(trace.catalog(oracle))

    def test_complete_catalog_has_no_missing_or_repeated_cases(self):
        self.assertEqual(len(self.cases),5482)
        self.assertEqual(len({r[0] for r in self.cases}),5482)
        self.assertEqual(dict(collections.Counter(r[2] for r in self.cases)),{0:113,1:13,2:65,3:4775,4:516})
        for prefix,count in [('initial-table-byte-',4200),('initial-gdt-bit-',573),('target-',512),('random-layout-',32)]:
            self.assertEqual(sum(r[0].startswith(prefix) for r in self.cases),count)

    def test_complete_positive_and_refusal_payloads_are_admitted(self):
        for case in (self.cases[0],self.cases[79],self.cases[111],self.cases[112],self.cases[-1]):
            self.assertEqual(trace.trace_row(oracle,row_for(case),case)['status'],case[2])

    def test_changed_idt_tss_gdt_bytes_refuse_with_fresh_hashes(self):
        case=self.cases[0]
        for root,offset in ((1,4),(1,32*16+4),(1,4100),(1,4132),(1,4198),(2,32)):
            row=row_for(case);raw=bytearray.fromhex(row['after_hex'][root]);raw[offset]^=1
            row['after_hex'][root]=raw.hex();row['outputs_sha256'][root]=trace.sha(raw)
            with self.assertRaises(ValueError):trace.trace_row(oracle,row,case)

    def test_changed_inputs_refuse_with_fresh_input_hashes(self):
        case=self.cases[0];row=row_for(case);raw=bytearray.fromhex(row['before_hex'][0]);raw[-1]^=1
        row['before_hex'][0]=raw.hex();row['inputs_sha256'][0]=trace.sha(raw)
        with self.assertRaises(ValueError):trace.trace_row(oracle,row,case)

    def test_refusal_cannot_publish_part_of_a_descriptor(self):
        case=next(r for r in self.cases if r[0]=='target-255-0');row=row_for(case)
        raw=bytearray.fromhex(row['after_hex'][1]);raw[0]=1
        row['after_hex'][1]=raw.hex();row['outputs_sha256'][1]=trace.sha(raw)
        with self.assertRaises(ValueError):trace.trace_row(oracle,row,case)

    def test_order_and_strict_scalar_types_are_required(self):
        case=self.cases[0]
        for row in (row_for(self.cases[1]),dict(row_for(case),status=False),dict(row_for(case),root_lengths=[True,4200,72])):
            with self.assertRaises(ValueError):trace.trace_row(oracle,row,case)

    def test_guard_allocation_overlap_extent_and_types_are_refused(self):
        case=self.cases[0];original=row_for(case)
        for mode in ('overlap','short','bool'):
            row=copy.deepcopy(original)
            if mode=='overlap':row['allocation_ranges'][1]=row['allocation_ranges'][0]
            elif mode=='short':row['allocation_ranges'][0][1]-=1
            else:row['allocation_ranges'][0][0]=True
            with self.assertRaises(ValueError):trace.trace_row(oracle,row,case)

    def test_six_mutant_oracles_have_the_declared_changed_fields(self):
        for name,old,new in trace.CONTROLS:
            before,after=trace.control_roots(oracle,name)
            self.assertEqual(before[0],after[0]);self.assertNotEqual(after,oracle.expected_roots(before[0],before[2]))
            self.assertEqual(tuple(map(len,after)),trace.ROOT_BYTES)
            with self.assertRaises(AssertionError):oracle.assert_descriptor_fields(*after)
        with self.assertRaises(ValueError):trace.control_roots(oracle,'unknown')

    def test_truncated_trace_cannot_claim_a_complete_catalog(self):
        with tempfile.TemporaryDirectory() as temp:
            output=Path(temp);path=output/'calls.jsonl.gz';row=row_for(self.cases[0])
            path.write_bytes(gzip.compress((json.dumps(row)+'\n').encode()))
            report=dict(trace=support.identity(path),cases=[{k:row[k] for k in ('label','status','root_lengths','inputs_sha256','outputs_sha256')}])
            with self.assertRaises(ValueError):trace.readback(oracle,report,output)

    def test_original_command_keeps_baseline_and_candidate_roles_distinct(self):
        selected=dict(original_root='/original',runtime_selection={'baseline_report':{'path':'/baseline/report.json'}})
        argv=support.command(selected,'/python',Path('/new'))
        self.assertEqual(argv[argv.index('--runtime-report')+1],'/baseline/report.json')
        self.assertEqual(argv[argv.index('--profile-report')+1],'/baseline/report.json')
        self.assertEqual(argv[-2:],['--output','/new'])
        self.assertIn('/original/tests/test_disk_init_descriptor_tables.py',argv)

    def test_missing_duplicate_or_changed_target_recipe_is_refused(self):
        recipe=support.target_recipe(ROOT)
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);(root/'tools').mkdir();p=root/'tools/disk_init_runtime.mk'
            original=support.TARGET+': disk-init-runtime\n'+recipe
            p.write_text(original);self.assertEqual(support.target_recipe(root),recipe)
            for bad in (original+original,original.replace('--runtime-report','--another-report'),''):
                p.write_text(bad)
                with self.assertRaises(ValueError):support.target_recipe(root)

    def test_failed_child_retains_real_exit_and_diagnostics(self):
        with tempfile.TemporaryDirectory() as temp:
            folder=Path(temp);saved=[]
            launch=dict(command=[sys.executable,'-I','-S','-B','-c',"import sys;print('before-failure');sys.stderr.write('diagnostic\\n');sys.exit(3)"],
                cwd=str(folder),environment={'PATH':'/usr/bin:/bin'},timeout_seconds=5,timed_out=False,returncode=None)
            runner.launch_original(launch,folder/'stdout',folder/'stderr',lambda:saved.append(copy.deepcopy(launch)))
            self.assertEqual(launch['returncode'],3);self.assertEqual(len(saved),1)
            self.assertEqual((folder/'stdout').read_text(),'before-failure\n')
            self.assertEqual((folder/'stderr').read_text(),'diagnostic\n')

if __name__=='__main__':unittest.main(verbosity=2)
