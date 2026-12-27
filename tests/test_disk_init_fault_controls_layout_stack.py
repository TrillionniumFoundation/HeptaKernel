#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic tamper controls for the original layout/stack saved evidence."""
import collections,copy,gzip,json,sys,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_fault_controls_layout_stack_trace as trace
import disk_init_fault_controls_layout_stack_support as support
import test_disk_init_elf_layout as layout
import test_disk_init_start_stack as stack


def saved(kind,wanted):
    label,before,status,lengths=wanted;after=trace.expected(kind,before,status)
    keys=('inputs_sha256','outputs_sha256') if kind=='layout' else ('input_sha256','output_sha256')
    return dict(label=label,status=status,root_lengths=list(lengths),
        **{keys[0]:[trace.sha(v) for v in before],keys[1]:[trace.sha(v) for v in after]},
        before_hex=[v.hex() for v in before],after_hex=[v.hex() for v in after],
        allocation_ranges=[[0x10000+i*0x10000,0x10000+i*0x10000+len(v)+64] for i,v in enumerate(before)])


class LayoutStackEvidenceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.catalog={'layout':list(trace.layout_catalog(layout)),'stack':list(trace.stack_catalog())}

    def test_full_original_catalog_and_status_counts(self):
        self.assertEqual(dict(collections.Counter(r[2] for r in self.catalog['layout'])),{0:9,2:4,1:6,8:8})
        self.assertEqual(dict(collections.Counter(r[2] for r in self.catalog['stack'])),{0:24,3:23,1:5,2:6})
        for kind,rows in self.catalog.items():
            self.assertEqual(len({r[0] for r in rows}),len(rows))
            for row in rows:trace.trace_row(kind,saved(kind,row),row)

    def test_stack_semantics_match_original_and_legacy_argv_layout(self):
        for row in self.catalog['stack']:
            if row[2]==0:self.assertEqual(trace.expected('stack',row[1],0)[1:],stack.expected_page(row[1][0],row[1][1]))
        legacy=next(r for r in self.catalog['stack'] if r[0]=='existing-single-short-argv-model')
        rsp,page=stack.legacy_stack_model([b'/bin/init'],[])
        self.assertEqual(trace.expected('stack',legacy[1],0)[1:],(page,trace.WORDS(rsp,192)))

    def test_full_output_corruption_with_fresh_hashes_is_refused(self):
        for kind,root,offset in [('layout',2,0),('stack',1,3904),('stack',1,3912),('stack',1,4041),('stack',2,0)]:
            wanted=self.catalog[kind][0];row=saved(kind,wanted)
            raw=bytearray.fromhex(row['after_hex'][root]);raw[offset]^=1
            row['after_hex'][root]=raw.hex();key='outputs_sha256' if kind=='layout' else 'output_sha256';row[key][root]=trace.sha(raw)
            with self.assertRaises(ValueError):trace.trace_row(kind,row,wanted)

    def test_refusal_cannot_modify_any_root(self):
        for kind in self.catalog:
            wanted=next(r for r in self.catalog[kind] if r[2]);key='outputs_sha256' if kind=='layout' else 'output_sha256'
            for index in range(3):
                row=saved(kind,wanted);raw=bytearray.fromhex(row['after_hex'][index]);raw[0]^=1
                row['after_hex'][index]=raw.hex();row[key][index]=trace.sha(raw)
                with self.assertRaises(ValueError):trace.trace_row(kind,row,wanted)

    def test_changed_input_and_reordered_case_are_refused(self):
        for kind in self.catalog:
            wanted=self.catalog[kind][0];row=saved(kind,wanted);row['label']=self.catalog[kind][1][0]
            with self.assertRaises(ValueError):trace.trace_row(kind,row,wanted)
            row=saved(kind,wanted);raw=bytearray.fromhex(row['before_hex'][0]);raw[-1]^=1
            row['before_hex'][0]=raw.hex();key='inputs_sha256' if kind=='layout' else 'input_sha256';row[key][0]=trace.sha(raw)
            with self.assertRaises(ValueError):trace.trace_row(kind,row,wanted)

    def test_strict_status_lengths_and_allocation_types(self):
        wanted=self.catalog['stack'][0]
        for mode in ('status','length','allocation','overlap','short'):
            row=saved('stack',wanted)
            if mode=='status':row['status']=False
            elif mode=='length':row['root_lengths'][0]=True
            elif mode=='allocation':row['allocation_ranges'][0][0]=True
            elif mode=='overlap':row['allocation_ranges'][1]=row['allocation_ranges'][0]
            else:row['allocation_ranges'][0][1]-=1
            with self.assertRaises(ValueError):trace.trace_row('stack',row,wanted)

    def test_complete_trace_requires_exact_order_and_eof(self):
        with tempfile.TemporaryDirectory() as temp:
            folder=Path(temp);p=folder/'calls.jsonl.gz'
            for kind,rows in self.catalog.items():
                originals=[saved(kind,r) for r in rows]
                def check(actual):
                    p.write_bytes(gzip.compress(b''.join((json.dumps(r)+'\n').encode() for r in actual)))
                    report=dict(trace=support.identity(p),cases=[trace.trace_row(kind,r,w) for r,w in zip(originals,rows)],
                        native_calls=len(rows),accepted_calls=sum(r[2]==0 for r in rows),
                        complete_root_bytes_compared=sum(sum(map(len,r[1])) for r in rows))
                    return trace.readback(kind,layout if kind=='layout' else stack,report,folder)
                self.assertEqual(check(originals)['complete_payload_calls_replayed'],len(rows))
                for bad in (originals[:-1],originals+[originals[-1]],originals[1:]+originals[:1]):
                    with self.assertRaises(ValueError):check(bad)

    def test_six_control_hash_oracles_retain_exact_source_changes(self):
        source=(ROOT/'src/disk_init_start_stack.hepta').read_bytes();hashes=[]
        for name,old,new in trace.CONTROLS:
            self.assertEqual(source.count(old),1);self.assertNotEqual(old,new)
            before,good,wrong=trace.mutant_roots(name)
            self.assertEqual(good,(before[0],*stack.expected_page(before[0],before[1])))
            self.assertEqual(wrong[0],before[0]);self.assertEqual(wrong[2],good[2]);self.assertNotEqual(wrong,good)
            hashes.append(trace.sha(wrong[1]))
        self.assertEqual(len(set(hashes)),6)
        self.assertEqual(trace.mutant_roots('nul-terminator')[2][1][4040:4042],b't\1')

    def test_recipe_rejects_extra_commands_options_and_prerequisites(self):
        for row in support.CONSUMERS:
            valid=support.recipe(ROOT,row)
            with tempfile.TemporaryDirectory() as temp:
                root=Path(temp);(root/'tools').mkdir();path=root/'tools/disk_init_runtime.mk'
                content=row[1]+': disk-init-runtime\n\t'+valid['command']+'\n'
                path.write_text(content);self.assertEqual(support.recipe(root,row),valid)
                for changed in (content+content,content.replace(': disk-init-runtime',': another'),
                    content.replace('\n\t','\n\tfalse\n\t'),content.replace(' --output',' --core-compiler /another --output')):
                    path.write_text(changed)
                    with self.assertRaises(ValueError):support.recipe(root,row)

    def test_original_commands_keep_candidate_and_baseline_distinct(self):
        selected=dict(original_root='/original',boot_selection={'runtime_selection':{'baseline_report':{'path':'/baseline/report.json'}}})
        for row in support.CONSUMERS:
            command=support.command(row,selected,'/python',Path('/new')/row[1])
            self.assertEqual(command[command.index('--runtime-report')+1],'/baseline/report.json')
            self.assertEqual(command[command.index('--profile-report')+1],'/baseline/report.json')
            self.assertIn('/original/'+row[2],command)


if __name__=='__main__':unittest.main()
