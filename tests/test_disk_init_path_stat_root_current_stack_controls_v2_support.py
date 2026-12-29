#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Focused source-only regression for real patch-list artifact shapes."""
from pathlib import Path
import json,sys,tempfile,unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_disk_init_path_stat_root_current_stack_controls as original
import test_disk_init_path_stat_root_current_stack_controls_v2 as revised
import author_disk_init_path_stat_root_current_stack_controls_v2 as author
class PatchArtifactRegression(unittest.TestCase):
    def test_typed_patch_arrays_keep_report_checks_and_complete_canonical_comparison(self):
        self.assertTrue(author.check()['complete_inverse'])
        with tempfile.TemporaryDirectory(prefix='current103-patch-regression-') as temporary:
            roots=[Path(temporary)/name for name in ('left','right')]
            for root in roots:
                case=root/'fixture';case.mkdir(parents=True)
                rows=[{'address':4096,'before':'48','after':'49'}]
                headers=[{'image':'linked','file_offset':124,'before':6,'after':7},
                         {'image':'image','file_offset':108,'before':6,'after':7}]
                for name,value in (('patches.json',rows),('program-header-changes.json',headers)):
                    target=case/name;target.write_text(json.dumps(value,indent=2)+'\n')
                    self.assertEqual(author.read_artifact_json('fixture/'+name,target.read_bytes()),value)
                    with self.assertRaisesRegex(ValueError,'Expected a JSON report object'):
                        revised.read_json(target.read_bytes())
                (case/'unchanged.bin').write_bytes(b'reader fixture; never executed\x00')
                (root/'proof.json').write_text(json.dumps({'fixture':True})+'\n')
                records={str(p.relative_to(root)):revised.identity(p) for p in sorted(root.rglob('*')) if p.is_file()}
                (root/'artifacts.json').write_text(json.dumps(records,sort_keys=True)+'\n')
                (root/'report.json').write_text(json.dumps({'artifacts':revised.identity(root/'artifacts.json'),
                    'external_input':'/unchanged/external/report.json'},sort_keys=True)+'\n')
                with self.assertRaisesRegex(ValueError,'Expected a JSON report object'):
                    original.canonical_artifacts(root)
            self.assertEqual(revised.canonical_artifacts(roots[0]),revised.canonical_artifacts(roots[1]))
            self.assertEqual(author.read_artifact_json('empty/patches.json',b'[]'),[])
            for name,raw in (
                ('fixture/patches.json',b'{}'),
                ('fixture/patches.json',b'[{"address":false,"before":"48","after":"49"}]'),
                ('fixture/patches.json',b'[{"address":1,"before":"48","after":"4"}]'),
                ('fixture/patches.json',b'[{"address":1,"before":"48","before":"48","after":"49"}]'),
                ('fixture/patches.json',b'[{"address":NaN,"before":"48","after":"49"}]'),
                ('fixture/program-header-changes.json',b'[{"image":"other","file_offset":1,"before":6,"after":7}]'),
                ('fixture/unexpected.json',b'[]')):
                with self.assertRaises(ValueError):author.read_artifact_json(name,raw)
if __name__=='__main__':unittest.main()
