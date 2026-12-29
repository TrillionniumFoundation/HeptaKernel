#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import linux_kconfig_evaluated_cross as cross
import linux_kconfig_evaluated as fixed


def generated(arch, *paths, cc=None, ld=None):
    prefix = cross.ARCH[arch][0]
    return ('autoconfig := include/config/auto.conf\n\ndeps_config := \\\n' +
            ''.join('\t' + p + ' \\\n' for p in paths) +
            '\n$(autoconfig): $(deps_config)\n$(deps_config): ;\n\n' +
            ''.join(f'ifneq "$({k})" "{v}"\n$(autoconfig): FORCE\nendif\n' for k, v in
                    [('ARCH', arch), ('CC', cc or prefix+'gcc'), ('LD', ld or prefix+'ld')])).encode()


class CrossAdmission(unittest.TestCase):
    def test_elf_target_class_endian_and_type(self):
        for machine, cls, endian in [(183, 2, 1), (243, 2, 1), (243, 1, 1), (40, 1, 2)]:
            raw = bytearray(64 if cls == 2 else 52)
            raw[:7] = b'\x7fELF'+bytes([cls,endian,1])
            struct.pack_into('<HH' if endian == 1 else '>HH',raw,16,1,machine)
            self.assertEqual(cross.elf_identity(raw),(machine,cls,endian,1))
            struct.pack_into('<HH' if endian == 1 else '>HH',raw,16,2,machine)
            with self.assertRaisesRegex(ValueError,'relocatable'):
                cross.elf_identity(raw)
        for raw in (b'',b'not ELF',b'\x7fELF\x02\x01\x01'+b'\0'*45):
            with self.assertRaises(ValueError):
                cross.elf_identity(raw)

    def test_arch_specific_dependency_graph(self):
        for arch in cross.ARCH:
            paths = ['Kconfig',f'arch/{cross.source_arch(arch)}/Kconfig']
            self.assertEqual(cross.dependencies(generated(arch,*paths),arch),paths)
            for path in ('../Kconfig','/Kconfig','arch//Kconfig','Kconfig'):
                with self.subTest(arch=arch,path=path),self.assertRaises(ValueError):
                    cross.dependencies(generated(arch,*paths,path),arch)
            with self.assertRaisesRegex(ValueError,'architecture root'):
                cross.dependencies(generated(arch,'Kconfig','arch/x86/Kconfig'),arch)

    def test_actual_config_target_and_compiler_binding(self):
        for arch, config in [('arm64',b'CONFIG_ARM64=y\nCONFIG_64BIT=y\n'),
                             ('riscv',b'CONFIG_RISCV=y\nCONFIG_64BIT=y\nCONFIG_ARCH_RV64I=y\n'),
                             ('arm',b'CONFIG_ARM=y\n')]:
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as td:
                source=Path(td); (source/f'arch/{arch}').mkdir(parents=True)
                paths=['Kconfig',f'arch/{arch}/Kconfig']; tracked={}
                for p in paths:
                    (source/p).write_bytes(b'config X\n');tracked[p]=('100644','blob',fixed.blob(b'config X\n'))
                cmd=generated(arch,*paths)
                r=cross.check_profile(config,config,cmd,arch,source,tracked)
                self.assertEqual(r['counts']['parsed_include_files'],2)
                self.assertEqual(r['resolved_bits'],32 if arch=='arm' else 64)
                for key,wrong in [('CC',generated(arch,*paths,cc='gcc')),('LD',generated(arch,*paths,ld='ld'))]:
                    with self.assertRaisesRegex(ValueError,'did not bind '+key):
                        cross.check_profile(config,config,wrong,arch,source,tracked)
                with self.assertRaisesRegex(ValueError,'architecture contradicts'):
                    cross.check_profile(b'CONFIG_OTHER=y\n',b'CONFIG_OTHER=y\n',cmd,arch,source,tracked)
                with self.assertRaisesRegex(ValueError,'auto.conf disagrees'):
                    cross.check_profile(config,b'CONFIG_OTHER=y\n',cmd,arch,source,tracked)
                (source/'Kconfig').write_bytes(b'wrong source')
                with self.assertRaisesRegex(ValueError,'blob identity differs'):
                    cross.check_profile(config,config,cmd,arch,source,tracked)

    def test_riscv_width_choices_are_not_assumed(self):
        with tempfile.TemporaryDirectory() as td:
            source=Path(td);(source/'arch/riscv').mkdir(parents=True)
            paths=['Kconfig','arch/riscv/Kconfig'];tracked={}
            for p in paths:
                (source/p).write_bytes(b'config X\n');tracked[p]=('100644','blob',fixed.blob(b'config X\n'))
            cmd=generated('riscv',*paths)
            rv32=b'CONFIG_RISCV=y\nCONFIG_32BIT=y\nCONFIG_ARCH_RV32I=y\n'
            self.assertEqual(cross.check_profile(rv32,rv32,cmd,'riscv',source,tracked)['resolved_bits'],32)
            bad=rv32+b'CONFIG_64BIT=y\n'
            with self.assertRaisesRegex(ValueError,'ISA/width'):
                cross.check_profile(bad,bad,cmd,'riscv',source,tracked)

    def test_wrong_cli_arch_and_missing_genuine_compiler(self):
        p=subprocess.run([sys.executable,cross.__file__,'--source','/nonexistent','--out','/nonexistent','--arch','x86_64'],capture_output=True)
        self.assertEqual(p.returncode,2)
        self.assertIn(b'invalid choice',p.stderr)
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaisesRegex(ValueError,'missing genuine cross tool'):
                cross.cross_tools('arm64',td,{'PATH':td},Path(td))


if __name__ == '__main__':
    unittest.main()
