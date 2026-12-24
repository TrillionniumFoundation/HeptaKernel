#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import linux_kconfig_evaluated_cross as cross
import linux_kconfig_evaluated as fixed


class GeneratedDefaults(unittest.TestCase):
    def test_powerpc_actual_merge_sources_and_external_refusal(self):
        with tempfile.TemporaryDirectory() as td:
            source=Path(td);paths=['arch/powerpc/configs/ppc64_defconfig','arch/powerpc/configs/le.config'];tracked={}
            for rel in paths:
                p=source/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b'CONFIG_A=y\n');tracked[rel]=('100644','blob',fixed.blob(p.read_bytes()))
            trace=f'Using {source/paths[0]} as base\nMerging {source/paths[1]}\n'.encode()
            rows=cross.observed_defconfig_merges('powerpc',trace,source,tracked)
            self.assertEqual([x['path'] for x in rows],paths)
            self.assertEqual([x['role'] for x in rows],['base','merge'])
            with self.assertRaisesRegex(ValueError,'not observed'):
                cross.observed_defconfig_merges('powerpc',trace.splitlines()[0]+b'\n',source,tracked)
            with self.assertRaisesRegex(ValueError,'escaped pinned source'):
                cross.observed_defconfig_merges('powerpc',trace+b'Merging /external/foreign.config\n',source,tracked)
            with self.assertRaisesRegex(ValueError,'nonabsolute'):
                cross.observed_defconfig_merges('powerpc',trace+b'Merging local.config\n',source,tracked)
            (source/paths[1]).write_bytes(b'bad')
            with self.assertRaisesRegex(ValueError,'blob identity differs'):
                cross.observed_defconfig_merges('powerpc',trace,source,tracked)

    def test_mips_observed_base_fragments_and_board_fragments(self):
        with tempfile.TemporaryDirectory() as td:
            source=Path(td);paths=['arch/mips/configs/generic_defconfig','arch/mips/configs/generic/32r2.config','arch/mips/configs/generic/el.config','arch/mips/configs/generic/board-virt.config'];tracked={}
            for rel in paths:
                p=source/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(rel.encode());tracked[rel]=('100644','blob',fixed.blob(p.read_bytes()))
            trace=(f'Using {source/paths[0]} as base\n'+''.join(f'Merging {source/x}\n' for x in paths[1:])).encode()
            self.assertEqual([r['path'] for r in cross.observed_defconfig_merges('mips',trace,source,tracked)],paths)
            with self.assertRaisesRegex(ValueError,'not observed'):
                cross.observed_defconfig_merges('mips',trace.replace(f'Merging {source/paths[2]}\n'.encode(),b''),source,tracked)

    def test_new_arch_width_endian_and_cross_identity(self):
        cases=[('powerpc',b'CONFIG_PPC=y\nCONFIG_PPC64=y\nCONFIG_64BIT=y\nCONFIG_CPU_LITTLE_ENDIAN=y\n',64,'little'),
               ('powerpc',b'CONFIG_PPC=y\nCONFIG_PPC32=y\nCONFIG_CPU_BIG_ENDIAN=y\n',32,'big'),
               ('mips',b'CONFIG_MIPS=y\nCONFIG_32BIT=y\nCONFIG_CPU_LITTLE_ENDIAN=y\n',32,'little'),
               ('s390',b'CONFIG_S390=y\nCONFIG_64BIT=y\nCONFIG_CPU_BIG_ENDIAN=y\n',64,'big'),
               ('loongarch',b'CONFIG_LOONGARCH=y\nCONFIG_64BIT=y\n',64,'little')]
        for arch,config,bits,endian in cases:
            with self.subTest(arch=arch,bits=bits),tempfile.TemporaryDirectory() as td:
                root=Path(td);(root/f'arch/{arch}').mkdir(parents=True);paths=['Kconfig',f'arch/{arch}/Kconfig'];tracked={}
                for rel in paths:
                    p=root/rel;p.write_bytes(b'config X\n');tracked[rel]=('100644','blob',fixed.blob(p.read_bytes()))
                prefix=cross.ARCH[arch][0];cmd=('deps_config := \\\n'+''.join('\t'+p+' \\\n' for p in paths)+'\n$(autoconfig): $(deps_config)\n'+''.join(f'ifneq "$({k})" "{v}"\n' for k,v in [('ARCH',arch),('CC',prefix+'gcc'),('LD',prefix+'ld')])).encode()
                r=cross.check_profile(config,config,cmd,arch,root,tracked)
                self.assertEqual(r['resolved_bits'],bits);self.assertEqual(r['resolved_endian'],endian)
                if arch=='s390':
                    bad=config.replace(b'CONFIG_CPU_BIG_ENDIAN=y\n',b'')
                    with self.assertRaisesRegex(ValueError,'endian inconsistent'):cross.check_profile(bad,bad,cmd,arch,root,tracked)

if __name__=='__main__':unittest.main()
