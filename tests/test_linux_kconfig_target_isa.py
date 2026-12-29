#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
import sys,tempfile,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import linux_kconfig_evaluated_cross as cross
import linux_kconfig_evaluated as fixed


class TargetISA(unittest.TestCase):
    @staticmethod
    def fixture(root,arch):
        srcarch=cross.source_arch(arch);(root/f'arch/{srcarch}').mkdir(parents=True);paths=['Kconfig',f'arch/{srcarch}/Kconfig'];tracked={}
        for rel in paths:
            p=root/rel;p.write_bytes(b'config X\n');tracked[rel]=('100644','blob',fixed.blob(p.read_bytes()))
        prefix=cross.ARCH[arch][0];cmd=('deps_config := \\\n'+''.join('\t'+p+' \\\n' for p in paths)+'\n$(autoconfig): $(deps_config)\n'+''.join(f'ifneq "$({k})" "{v}"\n' for k,v in [('ARCH',arch),('CC',prefix+'gcc'),('LD',prefix+'ld')])).encode()
        return tracked,cmd

    def test_sparc64_alias_and_actual_width(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);tracked,cmd=self.fixture(root,'sparc64');cfg=b'CONFIG_SPARC=y\nCONFIG_SPARC64=y\nCONFIG_64BIT=y\nCONFIG_CPU_BIG_ENDIAN=y\n'
            r=cross.check_profile(cfg,cfg,cmd,'sparc64',root,tracked);self.assertEqual(r['resolved_bits'],64);self.assertEqual(r['resolved_endian'],'big')
            with self.assertRaisesRegex(ValueError,'architecture root'):
                cross.dependencies(cmd.replace(b'arch/sparc/Kconfig',b'arch/sparc64/Kconfig'),'sparc64')
            bad=cfg.replace(b'CONFIG_64BIT=y\n',b'')
            with self.assertRaisesRegex(ValueError,'SPARC64 width/endian'):
                cross.check_profile(bad,bad,cmd,'sparc64',root,tracked)

    def test_arc_target_isa_is_not_inferred_from_compiler_name(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);tracked,cmd=self.fixture(root,'arc')
            for isa,wanted in [('CONFIG_ISA_ARCOMPACT','arcompact'),('CONFIG_ISA_ARCV2','arcv2')]:
                cfg=f'CONFIG_ARC=y\n{isa}=y\n'.encode();r=cross.check_profile(cfg,cfg,cmd,'arc',root,tracked);self.assertEqual(r['resolved_isa'],wanted)
            bad=b'CONFIG_ARC=y\nCONFIG_ISA_ARCOMPACT=y\nCONFIG_ISA_ARCV2=y\n'
            with self.assertRaisesRegex(ValueError,'ARC ISA/width'):
                cross.check_profile(bad,bad,cmd,'arc',root,tracked)

    def test_alpha_m68k_and_sh_byte_order(self):
        for arch,cfg,bits,endian in [('alpha',b'CONFIG_ALPHA=y\nCONFIG_64BIT=y\n',64,'little'),('m68k',b'CONFIG_M68K=y\nCONFIG_CPU_BIG_ENDIAN=y\n',32,'big'),('sh',b'CONFIG_SUPERH=y\nCONFIG_CPU_LITTLE_ENDIAN=y\n',32,'little'),('sh',b'CONFIG_SUPERH=y\nCONFIG_CPU_BIG_ENDIAN=y\n',32,'big')]:
            with tempfile.TemporaryDirectory() as td:
                root=Path(td);tracked,cmd=self.fixture(root,arch);r=cross.check_profile(cfg,cfg,cmd,arch,root,tracked)
                self.assertEqual(r['resolved_bits'],bits);self.assertEqual(r['resolved_endian'],endian)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);tracked,cmd=self.fixture(root,'sh');bad=b'CONFIG_SUPERH=y\nCONFIG_CPU_LITTLE_ENDIAN=y\nCONFIG_CPU_BIG_ENDIAN=y\n'
            with self.assertRaisesRegex(ValueError,'SuperH width/endian'):
                cross.check_profile(bad,bad,cmd,'sh',root,tracked)

    def test_parisc64_real_alias_not_conflicting_with_parisc(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);tracked,cmd=self.fixture(root,'parisc64')
            cfg=b'CONFIG_PARISC=y\nCONFIG_CPU_BIG_ENDIAN=y\nCONFIG_64BIT=y\n'
            self.assertEqual(cross.check_profile(cfg,cfg,cmd,'parisc64',root,tracked)['resolved_bits'],64)
            bad=cfg.replace(b'CONFIG_64BIT=y\n',b'')
            with self.assertRaisesRegex(ValueError,'PA-RISC64 width/endian'):
                cross.check_profile(bad,bad,cmd,'parisc64',root,tracked)

    def test_or1k_nios_and_microblaze_width_endian(self):
        for arch,cfg,endian in [
            ('openrisc',b'CONFIG_OPENRISC=y\nCONFIG_CPU_BIG_ENDIAN=y\n','big'),
            ('nios2',b'CONFIG_NIOS2=y\n','little'),
            ('microblaze',b'CONFIG_MICROBLAZE=y\nCONFIG_CPU_BIG_ENDIAN=y\n','big'),
            ('microblaze',b'CONFIG_MICROBLAZE=y\nCONFIG_CPU_LITTLE_ENDIAN=y\n','little')]:
            with tempfile.TemporaryDirectory() as td:
                root=Path(td);tracked,cmd=self.fixture(root,arch)
                self.assertEqual(cross.check_profile(cfg,cfg,cmd,arch,root,tracked)['resolved_endian'],endian)
                bad=cfg+b'CONFIG_64BIT=y\n'
                with self.assertRaises(ValueError):cross.check_profile(bad,bad,cmd,arch,root,tracked)

    def test_native_uml_guard_and_arch_width(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);tracked,cmd=self.fixture(root,'um')
            cmd+=b'ifneq "$(SUBARCH)" "x86"\nifneq "$(HEADER_ARCH)" "x86"\n'
            for cfg,bits in [(b'CONFIG_UML=y\nCONFIG_UML_X86=y\nCONFIG_X86_64=y\nCONFIG_64BIT=y\n',64),(b'CONFIG_UML=y\nCONFIG_UML_X86=y\nCONFIG_X86_32=y\n',32)]:
                self.assertEqual(cross.check_profile(cfg,cfg,cmd,'um',root,tracked)['resolved_bits'],bits)
                with self.assertRaisesRegex(ValueError,'SUBARCH'):
                    cross.check_profile(cfg,cfg,cmd.replace(b'ifneq "$(SUBARCH)" "x86"\n',b''),'um',root,tracked)

    def test_hexagon_requires_real_llvm_binding_and_isa(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);tracked,cmd=self.fixture(root,'hexagon')
            cmd=cmd.replace(b'ifneq "$(CC)" "gcc"',b'ifneq "$(CC)" "clang"').replace(b'ifneq "$(LD)" "ld"',b'ifneq "$(LD)" "ld.lld"')
            cmd+=b'ifneq "$(CLANG_FLAGS)" "--target=hexagon-linux-musl -fintegrated-as -Werror=unknown-warning-option -Werror=ignored-optimization-argument -Werror=option-ignored -Werror=unused-command-line-argument"\n'
            cfg=b'CONFIG_HEXAGON=y\nCONFIG_HEXAGON_ARCH_VERSION=2\n'
            self.assertEqual(cross.check_profile(cfg,cfg,cmd,'hexagon',root,tracked)['resolved_isa'],'2')
            with self.assertRaisesRegex(ValueError,'version missing'):
                cross.check_profile(b'CONFIG_HEXAGON=y\n',b'CONFIG_HEXAGON=y\n',cmd,'hexagon',root,tracked)
            with self.assertRaisesRegex(ValueError,'CC'):
                cross.check_profile(cfg,cfg,cmd.replace(b'"clang"',b'"gcc"'),'hexagon',root,tracked)

    def test_csky_exact_cpu_and_assembler_features(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);tracked,cmd=self.fixture(root,'csky')
            cfg=b'CONFIG_CSKY=y\nCONFIG_CPU_CK807=y\nCONFIG_CPU_HAS_FPU=y\n'
            val=cross.check_profile(cfg,cfg,cmd,'csky',root,tracked)
            self.assertEqual(val['resolved_isa'],'ck807');self.assertEqual(val['resolved_assembler_cpu'],'ck807f')
            bad=cfg+b'CONFIG_CPU_CK810=y\n'
            with self.assertRaisesRegex(ValueError,'CPU/width/endian'):
                cross.check_profile(bad,bad,cmd,'csky',root,tracked)

    def test_xtensa_decoded_variant_requires_pinned_physical_header(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);tracked,cmd=self.fixture(root,'xtensa')
            rel='arch/xtensa/variants/fsf/include/variant/core.h'
            header=root/rel;header.parent.mkdir(parents=True);header.write_bytes(b'#define XCHAL_HAVE_MUL32 0\n')
            tracked[rel]=('100644','blob',fixed.blob(header.read_bytes()))
            cfg=b'CONFIG_XTENSA=y\nCONFIG_XTENSA_VARIANT_NAME="fsf"\nCONFIG_CPU_BIG_ENDIAN=y\n'
            auto=b'CONFIG_XTENSA=y\nCONFIG_XTENSA_VARIANT_NAME=fsf\nCONFIG_CPU_BIG_ENDIAN=y\n'
            val=cross.check_profile(cfg,auto,cmd,'xtensa',root,tracked)
            self.assertEqual(val['resolved_isa'],'fsf')
            header.write_bytes(b'#define XCHAL_HAVE_MUL32 1\n')
            with self.assertRaises(ValueError):cross.check_profile(cfg,auto,cmd,'xtensa',root,tracked)

    def test_explicit_hexagon_version_rejects_nonhexagon_arch_and_bad_range(self):
        for arch,version in [('um',60),('hexagon',0),('hexagon',1000)]:
            with self.assertRaisesRegex(ValueError,'explicit Hexagon ISA version'):
                cross.qualify(Path('unused'),Path('unused-output'),arch,['defconfig'],'/usr/bin',None,None,None,5,version)

if __name__=='__main__':unittest.main()
