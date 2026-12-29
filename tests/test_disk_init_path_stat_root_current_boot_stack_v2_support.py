#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One source-only regression for actual assembler argv JSON artifact shape."""
from pathlib import Path
import json,sys,tempfile,unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_disk_init_path_stat_root_current_boot_stack as original
import test_disk_init_path_stat_root_current_boot_stack_v2 as revised
import author_disk_init_path_stat_root_current_boot_stack_v2 as author
class ArgvArtifactRegression(unittest.TestCase):
    def test_array_command_artifacts_preserve_object_reports_and_complete_comparison(self):
        self.assertTrue(author.check()['complete_inverse'])
        with tempfile.TemporaryDirectory(prefix='current103-argv-regression-') as temporary:
            roots=[Path(temporary)/name for name in ('left','right')]
            for root in roots:
                case=root/'fixture';case.mkdir(parents=True)
                argv=['/recorded/tool/as','--64','-o',str(case/'fixture.o'),str(case/'fixture.S')]
                command=case/'command.json'
                command.write_text(json.dumps(argv,indent=2)+'\n')
                (case/'fixture.o').write_bytes(b'reader-fixture-not-executed\x00')
                (case/'fixture.S').write_bytes(b'reader fixture; no assembler invocation\n')
                (root/'report.json').write_text(json.dumps({'command':revised.identity(command),
                    'external_source':'/unchanged/external/source.S'},sort_keys=True)+'\n')
                (root/'image-proof.json').write_text(json.dumps({'fixture':True})+'\n')
                with self.assertRaisesRegex(ValueError,'Expected a JSON report object'):
                    original.read_json(command.read_bytes())
                with self.assertRaisesRegex(ValueError,'Expected a JSON report object'):
                    original.canonical_artifacts(root)
                with self.assertRaisesRegex(ValueError,'Expected a JSON report object'):
                    revised.read_json(command.read_bytes())
                self.assertEqual(revised.read_argv(command.read_bytes()),argv)
            self.assertEqual(revised.canonical_artifacts(roots[0]),revised.canonical_artifacts(roots[1]))
            for bad in (b'{}',b'["as","--64","-o","a.o"]',
                        b'["as","--64","-o",false,"a.S"]',
                        b'["as","--64","-o",NaN,"a.S"]',
                        b'[{"x":1,"x":2},"--64","-o","a.o","a.S"]'):
                with self.assertRaises(ValueError):revised.read_argv(bad)
if __name__=='__main__':unittest.main()
