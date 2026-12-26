#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
from __future__ import annotations

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import linux_kconfig_evaluated as gate


class ConfigReaders(unittest.TestCase):
    def test_resolved_values_unset_and_exact_escape(self):
        raw = (b'# static header\nCONFIG_64BIT=y\n# CONFIG_UNUSED is not set\n'
               b'CONFIG_NUM=0x0f\nCONFIG_STR="a\\\\b\\\"c"\nCONFIG_EMPTY=""\nCONFIG_9P=m\n')
        expected = {'CONFIG_64BIT': 'y', 'CONFIG_UNUSED': None, 'CONFIG_NUM': '0x0f',
                    'CONFIG_STR': 'a\\b"c', 'CONFIG_EMPTY': '', 'CONFIG_9P': 'm'}
        self.assertEqual(gate.parse_dotconfig(raw), expected)
        actual = (b'CONFIG_64BIT=y\nCONFIG_NUM=0x0f\nCONFIG_STR=a\\b"c\n'
                  b'CONFIG_EMPTY=\nCONFIG_9P=m\n')
        self.assertEqual(gate.parse_autoconf(actual), {k: v for k, v in expected.items() if v is not None})

    def test_duplicate_or_malformed_config_is_never_ignored(self):
        for data in (b'CONFIG_X=y\nCONFIG_X=m\n', b'# CONFIG_X is not set\nCONFIG_X=y\n',
                     b'CONFIG_X="bad\\q"\n', b'CONFIG_X="bad"value"\n', b'CONFIG_X="bad\n',
                     b'CONFIG_X=arbitrary\n', b'# CONFIG_X malformed\n', b'rubbish\n'):
            with self.subTest(data=data), self.assertRaises(ValueError):
                gate.parse_dotconfig(data)
        for data in (b'CONFIG_X=y\nCONFIG_X=m\n', b'CONFIG_X\n', b'\n'):
            with self.subTest(data=data), self.assertRaises(ValueError):
                gate.parse_autoconf(data)

    @staticmethod
    def deps(*paths: str) -> bytes:
        return ('autoconfig := include/config/auto.conf\n\ndeps_config := \\\n' +
                ''.join('\t' + p + ' \\\n' for p in paths) +
                '\n$(autoconfig): $(deps_config)\n$(deps_config): ;\n\n'
                'ifneq "$(ARCH)" "x86_64"\n$(autoconfig): FORCE\nendif\n').encode()

    def test_generated_dependency_order_and_security(self):
        paths = ['Kconfig', 'arch/x86/Kconfig', 'scripts/Kconfig.include']
        self.assertEqual(gate.parsed_dependencies(self.deps(*paths)), paths)
        for extra in ('../Kconfig', '/Kconfig', 'arch//Kconfig', 'Kconfig'):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                gate.parsed_dependencies(self.deps(*paths, extra))
        with self.assertRaises(ValueError):
            gate.parsed_dependencies(self.deps('Kconfig', 'scripts/Kconfig.include'))
        with self.assertRaises(ValueError):
            gate.parsed_dependencies(self.deps(*paths).replace(b'\tarch/x86/Kconfig \\', b'arch/x86/Kconfig'))

    def test_generated_map_and_actual_blob_bound(self):
        with tempfile.TemporaryDirectory() as td:
            source = Path(td)
            (source / 'arch/x86').mkdir(parents=True)
            tracked = {}
            for p in ('Kconfig', 'arch/x86/Kconfig'):
                (source / p).write_bytes(b'config X\n')
                tracked[p] = ('100644', 'blob', gate.blob(b'config X\n'))
            dot = b'CONFIG_64BIT=y\nCONFIG_X86_64=y\n# CONFIG_X86_32 is not set\n'
            auto = b'CONFIG_64BIT=y\nCONFIG_X86_64=y\n'
            cmd = self.deps('Kconfig', 'arch/x86/Kconfig')
            report = gate.resolved_profile(dot, auto, cmd, 'x86_64', source, tracked)
            self.assertEqual(report['counts']['parsed_include_files'], 2)
            self.assertEqual(report['counts']['explicit_unset'], 1)
            with self.assertRaisesRegex(ValueError, 'auto.conf disagrees'):
                gate.resolved_profile(dot, auto.replace(b'CONFIG_64BIT=y', b'CONFIG_64BIT=m'),
                                      cmd, 'x86_64', source, tracked)
            with self.assertRaisesRegex(ValueError, 'contradicts'):
                gate.resolved_profile(dot, auto, cmd, 'i386', source, tracked)
            with self.assertRaisesRegex(ValueError, 'did not bind ARCH'):
                gate.resolved_profile(dot, auto, cmd.replace(b'"x86_64"', b'"i386"'),
                                      'x86_64', source, tracked)
            with self.assertRaisesRegex(ValueError, 'not a pinned regular'):
                gate.resolved_profile(dot, auto, self.deps('Kconfig', 'arch/x86/Kconfig', 'missing'),
                                      'x86_64', source, tracked)
            (source / 'Kconfig').write_bytes(b'bad mutation')
            with self.assertRaisesRegex(ValueError, 'blob identity differs'):
                gate.resolved_profile(dot, auto, cmd, 'x86_64', source, tracked)

    def test_file_modes_and_symlinks(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / 'target').write_bytes(b'data')
            (p / 'link').symlink_to('target')
            gate.verify_file(p, 'link', ('120000', 'blob', gate.blob(b'target')))
            with self.assertRaisesRegex(ValueError, 'leaf type'):
                gate.verify_file(p, 'link', ('100644', 'blob', gate.blob(b'data')))
            (p / 'dir').mkdir()
            (p / 'dir/f').write_bytes(b'data')
            (p / 'dirlink').symlink_to('dir', target_is_directory=True)
            with self.assertRaisesRegex(ValueError, 'symlink parent'):
                gate.verify_file(p, 'dirlink/f', ('100644', 'blob', gate.blob(b'data')))
            with self.assertRaisesRegex(ValueError, 'executable bit'):
                gate.verify_file(p, 'target', ('100755', 'blob', gate.blob(b'data')))


class Admission(unittest.TestCase):
    def test_wrong_pin_rejected_before_tree_use(self):
        with tempfile.TemporaryDirectory() as td:
            source = Path(td)
            with patch.object(gate, 'git', return_value=b'0'*40+b'\n'):
                with self.assertRaisesRegex(ValueError, 'wrong Linux commit pin'):
                    gate.tracked_tree(source)
            with patch.object(gate, 'git', side_effect=[gate.COMMIT.encode()+b'\n', b'0'*40+b'\n']):
                with self.assertRaisesRegex(ValueError, 'wrong Linux root tree pin'):
                    gate.tracked_tree(source)

    def test_unsupported_arch_timeout_and_existing_output_refuse(self):
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / 'source'
            source.mkdir()
            out = Path(td) / 'out'
            with self.assertRaisesRegex(ValueError, 'architecture'):
                gate.qualify(source, out, ['arm64'], ['defconfig'], '/bin', None, None, 120)
            with self.assertRaisesRegex(ValueError, 'profile'):
                gate.qualify(source, out, ['i386'], ['randconfig'], '/bin', None, None, 120)
            with self.assertRaisesRegex(ValueError, 'timeout'):
                gate.qualify(source, out, ['i386'], ['defconfig'], '/bin', None, None, 0)
            out.mkdir()
            with self.assertRaisesRegex(ValueError, 'fresh separate'):
                gate.qualify(source, out, ['i386'], ['defconfig'], '/bin', None, None, 120)

    def test_missing_tool_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaisesRegex(ValueError, 'missing required tool: make'):
                gate.build_env(td, Path(td), None, None)

    def test_wrong_arch_cli_refusal(self):
        p = subprocess.run([sys.executable, str(Path(gate.__file__)), '--source', '/nonexistent',
                            '--out', '/nonexistent', '--arch', 'arm64'], capture_output=True)
        self.assertEqual(p.returncode, 2)
        self.assertIn(b'invalid choice', p.stderr)


if __name__ == '__main__':
    unittest.main()
