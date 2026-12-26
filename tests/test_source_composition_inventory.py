#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic working trees for the read-only composition inventory."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import source_composition_inventory as report


class CompositionInventory(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / 'src').mkdir()
        (self.root / 'arch').mkdir()

    def put(self, path, data):
        where = self.root / path
        where.parent.mkdir(parents=True, exist_ok=True)
        where.write_bytes(data.encode() if isinstance(data, str) else data)
        return where

    def read(self):
        data = report.inventory(self.root)
        self.assertFalse(data['source_qualification_credit'])
        self.assertFalse(data['runtime_qualification_credit'])
        return data, {row['path']: row for row in data['source_files']}

    def test_mutually_exclusive_classes(self):
        header = 'hia-asm.v1 hepta.hia.program.v8 selfhost_elf\n'
        self.put('src/one.hepta', header)
        self.put('src/two.inc.hepta', 'fn fragment\nend')
        self.put('arch/arm64/three.hepta.in', header)
        self.put('arch/x86_64/boot.S', '.code32\n')
        self.put('arch/x86_64/vfs_guest_io.inc.S', '.code64')
        self.put('arch/x86_64/guest_pit_irq.inc', '#ifdef FLAG\n#endif\n')
        self.put('arch/x86_64/linker.ld', '')
        self.put('arch/x86_64/disk_init_probe_boot.ld.in', 'SECTIONS {}\n')
        self.put('src/extra.h', b'\xff\x00')
        self.put('tests/negative/fixture.hepta', header)
        self.put('build/file.S', '.code64\n')
        data, rows = self.read()
        self.assertEqual((data['files'], data['hia_files'], data['assembler_files']), (9, 3, 3))
        self.assertTrue(all(group['files'] == 1 for group in data['kinds'].values()))
        self.assertEqual(rows['src/one.hepta']['header_profile'], 'v8')
        self.assertIsNone(rows['src/two.inc.hepta']['header_profile'])
        self.assertEqual(rows['src/two.inc.hepta']['lines'], 2)
        self.assertEqual(rows['arch/arm64/three.hepta.in']['kind'], 'hia_template')
        self.assertEqual(rows['arch/x86_64/linker.ld']['lines'], 0)
        self.assertEqual(rows['src/extra.h']['purpose'], 'Unclassified')
        self.assertIn('VFS', rows['arch/x86_64/vfs_guest_io.inc.S']['purpose'])
        self.assertEqual(data['by_directory']['arch']['hia_template'], 1)

    def test_includes_and_external_inputs(self):
        self.put('arch/x86_64/boot.S', '#if CONFIG\n# include "local.inc"\n#endif\n'
                 '.include "../shared.inc.S"\n#include "../../build/caller.inc"\n'
                 '#include "missing.inc"\n// #include "local.inc"\n')
        self.put('arch/x86_64/local.inc', '#include "local.inc"\n')
        self.put('arch/shared.inc.S', '')
        self.put('build/caller.inc', '#include "arch/shared.inc.S"\n')
        data, rows = self.read()
        self.assertEqual([item['literal'] for item in data['outside_includes']],
                         ['../../build/caller.inc', 'missing.inc'])
        self.assertEqual(rows['arch/shared.inc.S']['references'],
                         [dict(kind='include', path='arch/x86_64/boot.S', line=4)])
        self.assertEqual(len(rows['arch/x86_64/local.inc']['references']), 2)
        self.assertEqual(data['kinds']['assembly_include']['targets'], {'include': 1})

    def test_references_are_distinct_from_build_claims(self):
        self.put('src/a.hepta', '')
        self.put('src/b.inc.hepta', '')
        self.put('src/none.hepta.in', '')
        self.put('Makefile', 'obj: src/a.hepta src/a.hepta\n\tcat src/a.hepta\n'
                 '# src/none.hepta.in\n')
        self.put('tools/rules.mk', 'out: src/b.inc.hepta\n')
        self.put('tools/compose.py', 'A = ROOT / "src/a.hepta"\nB = SRC / "b.inc.hepta"\n')
        self.put('tests/example.js', 'const name = "src/b.inc.hepta"\n')
        self.put('tests/fixture.py', 'paths = ["vendor/src/none.hepta.in", "build/none.hepta.in",\n'
                 '         "src/none.hepta.in.tmp", "src/" + name + ".hepta.in"]\n')
        self.put('tools/source_composition_inventory.py', 'name = "src/none.hepta.in"\n')
        self.put('tests/test_source_composition_inventory.py', 'name = "src/none.hepta.in"\n')
        data, rows = self.read()
        self.assertEqual(rows['src/none.hepta.in']['references'], [])
        self.assertEqual(data['kinds']['hia_source']['locations'],
                         dict(make_prerequisite=1, make_recipe=1, tools_path=1))
        self.assertEqual(data['kinds']['hia_fragment']['targets'],
                         dict(make_prerequisite=1, tools_basename=1, tests_path=1))
        self.assertEqual(data['kinds']['hia_source']['referenced'], 1)
        self.assertIn('tools/rules.mk:1', report.markdown(data))

    def test_ambiguous_basenames(self):
        self.put('src/a/shared.hepta', '')
        self.put('src/b/shared.hepta', '')
        self.put('arch/a.S', '')
        self.put('tests/reader.py', 'a = "shared.hepta"\nb = "src/b/shared.hepta"\n')
        _, rows = self.read()
        self.assertEqual(rows['src/a/shared.hepta']['references'], [])
        self.assertEqual(rows['src/b/shared.hepta']['references'],
                         [dict(kind='tests_path', path='tests/reader.py', line=2)])

    def test_content_and_evidence_change_independently(self):
        self.put('src/a.hepta', 'alpha')
        before, _ = self.read()
        self.put('tests/check.py', 'path = "src/a.hepta"\n')
        after, _ = self.read()
        self.assertEqual(before['source_sha256'], after['source_sha256'])
        self.assertNotEqual(before['source_files'], after['source_files'])
        self.put('src/a.hepta', 'ALPHA')
        changed, _ = self.read()
        self.assertNotEqual(changed['source_sha256'], after['source_sha256'])

    def test_cli_determinism_and_no_tree_writes(self):
        self.put('arch/x86_64/linker.ld', 'SECTIONS {}\n')
        self.put('src/a.hepta.in', 'fn template\n')
        self.put('tools/inputs.py', 'name = "src/a.hepta.in"\n')
        def snapshot():
            return {p.relative_to(self.root): (p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None)
                    for p in self.root.rglob('*')}
        before = snapshot()
        cmd = [sys.executable, '-IB', report.__file__, '--root', self.root]
        first = subprocess.check_output(cmd)
        self.assertEqual(first, subprocess.check_output(cmd))
        self.assertNotIn(str(self.root).encode(), first)
        rendered = subprocess.check_output([*cmd, '--format', 'markdown'])
        self.assertEqual(rendered, report.markdown(report.inventory(self.root)).encode())
        self.assertEqual(json.loads(first)['files'], 2)
        self.assertEqual(report.markdown(json.loads(first)).encode(), rendered)
        self.assertEqual(before, snapshot())

    def test_refuse_missing_root_and_source_symlinks(self):
        with self.assertRaisesRegex(ValueError, 'no source files'):
            self.read()
        target = self.put('outside.hepta', 'untracked input')
        linked = self.root / 'src' / 'alias.hepta'
        linked.symlink_to(target)
        with self.assertRaisesRegex(ValueError, 'non-regular source entry'):
            self.read()
        linked.unlink()
        (self.root / 'arch').rmdir()
        with self.assertRaisesRegex(ValueError, 'expected regular directory arch'):
            self.read()


if __name__ == '__main__':
    unittest.main()
