#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Genuine target-compiler upstream Linux Kconfig evaluations (bounded).

Keeps the existing x86 evaluation and lexical matrix immutable. The actual
cross Kbuild environment, not a host compiler with a different ARCH label,
qualifies each explicit configuration profile.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import struct
import subprocess
import sys

import linux_kconfig_evaluated as fixed

ARCH = {
    'arm64': ('aarch64-linux-gnu-', 'aarch64-linux-gnu', 183, 2, 'CONFIG_ARM64', 'defconfig'),
    'riscv': ('riscv64-linux-gnu-', 'riscv64-linux-gnu', 243, 2, 'CONFIG_RISCV', 'defconfig'),
    'arm': ('arm-linux-gnueabihf-', 'arm-linux-gnueabihf', 40, 1, 'CONFIG_ARM', 'multi_v7_defconfig'),
    'powerpc': ('powerpc64le-linux-gnu-', 'powerpc64le-linux-gnu', 21, 2, 'CONFIG_PPC', 'ppc64le_defconfig'),
    's390': ('s390x-linux-gnu-', 's390x-linux-gnu', 22, 2, 'CONFIG_S390', 'defconfig'),
    'mips': ('mips64el-linux-gnuabi64-', 'mips64el-linux-gnuabi64', 8, 2, 'CONFIG_MIPS', '32r2el_defconfig'),
    'loongarch': ('loongarch64-linux-gnu-', 'loongarch64-linux-gnu', 258, 2, 'CONFIG_LOONGARCH', 'loongson64_defconfig'),
    'alpha': ('alpha-linux-gnu-', 'alpha-linux-gnu', 36902, 2, 'CONFIG_ALPHA', 'defconfig'),
    'sparc64': ('sparc64-linux-gnu-', 'sparc64-linux-gnu', 43, 2, 'CONFIG_SPARC', 'sparc64_defconfig'),
    'm68k': ('m68k-linux-gnu-', 'm68k-linux-gnu', 4, 1, 'CONFIG_M68K', 'multi_defconfig'),
    'parisc': ('hppa-linux-gnu-', 'hppa-linux-gnu', 15, 1, 'CONFIG_PARISC', 'generic-32bit_defconfig'),
    'sh': ('sh4-linux-gnu-', 'sh4-linux-gnu', 42, 1, 'CONFIG_SUPERH', 'shx3_defconfig'),
    'arc': ('arc-linux-gnu-', 'arc-linux-gnu', 195, 1, 'CONFIG_ARC', 'haps_hs_smp_defconfig'),
    'parisc64': ('hppa64-linux-gnu-', 'hppa64-linux-gnu', 15, 2, 'CONFIG_PARISC', 'generic-64bit_defconfig'),
    'openrisc': ('or1k-elf-', 'or1k-elf', 92, 1, 'CONFIG_OPENRISC', 'or1ksim_defconfig'),
    'nios2': ('nios2-buildroot-linux-gnu-', 'nios2-buildroot-linux-gnu', 113, 1, 'CONFIG_NIOS2', '3c120_defconfig'),
    'microblaze': ('microblazeel-buildroot-linux-gnu-', 'microblazeel-buildroot-linux-gnu', 189, 1, 'CONFIG_MICROBLAZE', 'mmu_defconfig'),
    'um': ('', 'x86_64-linux-gnu', 62, 2, 'CONFIG_UML', 'x86_64_defconfig'),
    'hexagon': ('', 'hexagon-linux-musl', 164, 1, 'CONFIG_HEXAGON', 'comet_defconfig'),
    'csky': ('csky-linux-', 'csky-linux', 252, 1, 'CONFIG_CSKY', 'defconfig'),
    'xtensa': ('xtensa-linux-', 'xtensa-linux', 94, 1, 'CONFIG_XTENSA', 'iss_defconfig'),
}

def source_arch(arch: str) -> str:
    return {'sparc64': 'sparc', 'parisc64': 'parisc'}.get(arch, arch)
EARLIER_ARCHES = {'arm64', 'riscv', 'arm'}
GENERATED_DEFCONFIGS = {
    'powerpc': ('scripts/Makefile.defconf', 'arch/powerpc/configs/ppc64_defconfig',
                'arch/powerpc/configs/le.config'),
    'mips': ('arch/mips/configs/generic_defconfig', 'arch/mips/configs/generic/32r2.config',
             'arch/mips/configs/generic/el.config', 'arch/mips/tools/generic-board-config.sh'),
}
CROSS_TOOLS = ('gcc', 'ld', 'as', 'ar', 'nm', 'objcopy', 'objdump', 'readelf', 'strip')
PROBE_SOURCE = b'int hepta_kconfig_target_identity(void) { return 0; }\n'


def elf_identity(raw: bytes) -> tuple[int, int, int, int]:
    if len(raw) < 52 or raw[:4] != b'\x7fELF' or raw[4] not in (1, 2) or raw[5] not in (1, 2):
        raise ValueError('target probe did not emit an ELF object')
    if raw[4] == 2 and len(raw) < 64:
        raise ValueError('truncated ELF64 header')
    fmt = '<HH' if raw[5] == 1 else '>HH'
    typ, machine = struct.unpack_from(fmt, raw, 16)
    if raw[6] != 1 or typ != 1:
        raise ValueError('target probe is not a current relocatable ELF object')
    return machine, raw[4], raw[5], typ


def probe_run(argv: list[str], env: dict, cwd: Path, source: bytes | None = None) -> bytes:
    p = subprocess.run(argv, input=source, cwd=cwd, env=env, capture_output=True, timeout=30)
    if p.returncode:
        raise ValueError(f'actual target probe failed: {argv[0]}')
    return p.stdout


def target_names(arch: str) -> tuple[str, str]:
    return ('clang', 'ld.lld') if arch == 'hexagon' else (ARCH[arch][0]+'gcc', ARCH[arch][0]+'ld')


def target_probe(arch: str, env: dict, root: Path, bits: int, big_endian: bool, isa: str | None = None, source: Path | None = None, assembler_cpu: str | None = None) -> dict:
    prefix, machine_name, expected_machine, _, _, _ = ARCH[arch]
    probe_dir = root / f'elf-{bits}-{"be" if big_endian else "le"}'
    probe_dir.mkdir()
    options = []
    ldoptions = []
    if arch == 'riscv':
        if bits == 32:
            options = ['-march=rv32imac', '-mabi=ilp32']
            ldoptions = ['-m', 'elf32lriscv']
        elif bits == 64:
            options = ['-march=rv64imac', '-mabi=lp64']
            ldoptions = ['-m', 'elf64lriscv']
        else:
            raise ValueError('unsupported RISC-V width')
        if big_endian:
            raise ValueError('this RISC-V target profile does not bind big-endian')
    elif arch == 'arm64':
        if bits != 64:
            raise ValueError('ARM64 must resolve to 64-bit')
        if big_endian:
            options = ['-mbig-endian']
            ldoptions = ['-EB']
    elif arch == 'arm':
        if bits != 32:
            raise ValueError('ARM must resolve to 32-bit')
        if big_endian:
            options = ['-mbig-endian']
            ldoptions = ['-EB']
    elif arch == 'powerpc':
        if bits not in (32, 64):
            raise ValueError('unsupported PowerPC width')
        expected_machine = 21 if bits == 64 else 20
        options = [f'-m{bits}', '-mbig-endian' if big_endian else '-mlittle-endian']
        emul = (f'elf{bits}ppc' if big_endian else f'elf{bits}lppc')
        ldoptions = ['-m', emul]
    elif arch == 's390':
        if bits != 64 or not big_endian:
            raise ValueError('s390x requires 64-bit big-endian')
        options = ['-m64']
        ldoptions = ['-m', 'elf64_s390']
    elif arch == 'mips':
        if bits not in (32, 64):
            raise ValueError('unsupported MIPS width')
        options = [f'-march=mips{bits}r2', f'-mabi={bits}', '-EB' if big_endian else '-EL', '-mno-abicalls']
        ldoptions = ['-m', f'elf{bits}{"b" if big_endian else "l"}tsmip']
    elif arch == 'loongarch':
        if big_endian or bits not in (32, 64):
            raise ValueError('unsupported LoongArch width/endian')
        options = ['-mabi=lp64d'] if bits == 64 else ['-m32']
        ldoptions = ['-m', f'elf{bits}loongarch']
    elif arch == 'alpha':
        if bits != 64 or big_endian:
            raise ValueError('Alpha requires 64-bit little-endian')
        ldoptions = ['-m', 'elf64alpha']
    elif arch == 'sparc64':
        if bits != 64 or not big_endian:
            raise ValueError('SPARC64 request requires 64-bit big-endian')
        options = ['-m64']
        ldoptions = ['-m', 'elf64_sparc']
    elif arch == 'm68k':
        if bits != 32 or not big_endian:
            raise ValueError('m68k requires 32-bit big-endian')
        ldoptions = ['-m', 'm68kelf']
    elif arch == 'parisc':
        if bits not in (32,64) or not big_endian:
            raise ValueError('PA-RISC requires big-endian target')
        if bits == 64:
            options = ['-m64']
            ldoptions = ['-m', 'hppa64linux']
        else:
            ldoptions = ['-m', 'hppalinux']
    elif arch == 'parisc64':
        if bits != 64 or not big_endian:
            raise ValueError('PA-RISC64 requires 64-bit big-endian target')
        ldoptions = ['-m', 'hppa64linux']
    elif arch == 'openrisc':
        if bits != 32 or not big_endian:
            raise ValueError('OpenRISC requires 32-bit big-endian target')
    elif arch == 'nios2':
        if bits != 32 or big_endian:
            raise ValueError('Nios II requires 32-bit little-endian target')
    elif arch == 'microblaze':
        if bits != 32:
            raise ValueError('MicroBlaze requires 32-bit target')
        options = ['-mbig-endian' if big_endian else '-mlittle-endian']
        ldoptions = ['-EB' if big_endian else '-EL']
    elif arch == 'um':
        if bits not in (32,64) or big_endian:
            raise ValueError('native x86 UML target width/endian differs')
        expected_machine = 62 if bits == 64 else 3
        options = [f'-m{bits}']
        ldoptions = ['-m','elf_x86_64' if bits == 64 else 'elf_i386']
    elif arch == 'hexagon':
        if bits != 32 or big_endian:
            raise ValueError('Hexagon target width/endian differs')
        options = ['--target=hexagon-linux-musl']
        qualification = {}
        if isa is not None:
            if re.fullmatch(r'[0-9]+',isa) is None:
                raise ValueError('invalid resolved Hexagon ISA version')
            attempt = subprocess.run(['clang',*options,'-mv'+isa,'-dM','-E','-x','c','-'],
                                     env=env,cwd=probe_dir,input=b'',capture_output=True,timeout=30)
            qualification.update(requested_isa_version=isa, original_cc_option_exit=attempt.returncode,
                                 original_cc_option_stderr_sha256=fixed.digest(attempt.stderr))
            if attempt.returncode==0:
                options.append('-mv'+isa)
        macros = probe_run(['clang', *options, '-dM','-E','-x','c','-'],env,probe_dir,b'')
        found = re.search(rb'^#define __HEXAGON_ARCH__ ([0-9]+)$',macros,re.M)
        if not found:
            raise ValueError('Hexagon compiler did not identify its effective ISA')
        effective = found.group(1).decode()
        qualification.update(effective_isa_version=effective, compiler_macros_sha256=fixed.digest(macros),
                             exact_isa_match=(effective==isa) if isa is not None else None)
        (probe_dir/'compiler-macros.txt').write_bytes(macros)
        if isa is not None:
            (probe_dir/'requested-option.stderr').write_bytes(attempt.stderr)
        if qualification['exact_isa_match'] is False and attempt.returncode==0:
            raise ValueError('compiler accepted requested Hexagon ISA but reports another')
    elif arch == 'csky':
        if bits!=32 or big_endian:
            raise ValueError('CSKY requires 32-bit little-endian target')
        cpu = isa or 'ck807'
        if cpu not in ('ck610','ck807','ck810','ck860'):
            raise ValueError('unknown resolved CSKY CPU')
        assembler_cpu=assembler_cpu or cpu
        if re.fullmatch(cpu+r'f?v?t?',assembler_cpu) is None:
            raise ValueError('invalid CSKY assembler CPU extension')
        options=['-mcpu='+cpu,'-Wa,-mcpu='+assembler_cpu,'-mlittle-endian','-msoft-float','-mdiv']
        if cpu!='ck610':
            options.append('-mno-stack-size')
        ldoptions=['-EL']
        macros=probe_run([prefix+'gcc',*options,'-dM','-E','-x','c','-'],env,probe_dir,b'')
        expected_abi='1' if cpu=='ck610' else '2'
        if (f'#define __{cpu.upper()}__ 1'.encode() not in macros.splitlines() or
            f'#define __CSKYABI__ {expected_abi}'.encode() not in macros.splitlines() or
            b'#define __CSKYLE__ 1' not in macros.splitlines()):
            raise ValueError('CSKY actual compiler CPU/ABI macro mismatch')
        (probe_dir/'compiler-macros.txt').write_bytes(macros)
        csky_cpu={'cpu':cpu,'assembler_cpu':assembler_cpu,'abi':expected_abi,'macros_sha256':fixed.digest(macros)}
    elif arch == 'xtensa':
        if bits!=32:
            raise ValueError('Xtensa requires 32-bit target')
        # Match the genuine compiler default endian and resolved core; never
        # reconstruct an overlay from guessed macro values.
        macros=probe_run([prefix+'gcc','-dM','-E','-x','c','-'],env,probe_dir,b'')
        end=b'#define __XTENSA_EB__ 1' if big_endian else b'#define __XTENSA_EL__ 1'
        if end not in macros.splitlines():
            raise ValueError('Xtensa compiler default endian differs from profile')
        (probe_dir/'compiler-macros.txt').write_bytes(macros)
        xtensa_core={'compiler_macros_sha256':fixed.digest(macros),'resolved_variant':isa}
        if isa is not None:
            if source is None or re.fullmatch(r'[a-zA-Z0-9_]+',isa) is None:
                raise ValueError('invalid resolved Xtensa core variant')
            header=source/'arch/xtensa/variants'/isa/'include/variant/core.h'
            raw=header.read_bytes()
            comp=dict(re.findall(rb'^#define __XCHAL_([A-Z0-9_]+) ([0-9]+)$',macros,re.M))
            kernel=dict(re.findall(rb'^#define\s+XCHAL_([A-Z0-9_]+)\s+([0-9]+)(?=\s|$)',raw,re.M))
            overlap=sorted(set(comp)&set(kernel))
            if len(overlap)<30 or not {b'NUM_AREGS',b'HAVE_MUL32',b'HAVE_BE',b'HAVE_WINDOWED'}<=set(overlap):
                raise ValueError('insufficient overlapping Xtensa core features')
            conflicts=[{'name':k.decode(),'kernel':kernel[k].decode(),'compiler':comp[k].decode()} for k in overlap if kernel[k]!=comp[k]]
            xtensa_core.update(core_header_path=header.relative_to(source).as_posix(),
                               core_header_blob=fixed.blob(raw),overlap_macro_count=len(overlap),
                               compiler_numeric_macro_count=len(comp),kernel_numeric_macro_count=len(kernel),
                               conflicts=conflicts,no_observed_conflicts=not conflicts,
                               exact_core_match=False)
            # A subset without conflict not sufficient to prove full overlay.
    elif arch == 'sh':
        if bits != 32:
            raise ValueError('SuperH requires 32-bit target')
        options = ['-mb' if big_endian else '-ml']
        ldoptions = ['-EB'] if big_endian else ['-m', 'shlelf_linux']
    elif arch == 'arc':
        if bits != 32:
            raise ValueError('ARC requires 32-bit target')
        isa = isa or 'arcv2'
        if isa not in ('arcv2','arcompact'):
            raise ValueError('unsupported ARC ISA')
        expected_machine = 195 if isa == 'arcv2' else 93
        options = ['-mcpu=archs' if isa == 'arcv2' else '-mcpu=arc700',
                   '-mbig-endian' if big_endian else '-mlittle-endian']
        ldoptions = ['-m', 'arclinux'] + (['-EB'] if big_endian else [])
    cc,ld=target_names(arch)
    argv = [cc, *options, '-ffreestanding', '-fno-pic', '-x', 'c', '-c', '-', '-o', 'probe.o']
    probe_run(argv, env, probe_dir, PROBE_SOURCE)
    compiled = (probe_dir / 'probe.o').read_bytes()
    link = [ld, *ldoptions, '-r', '-o', 'linked.o', 'probe.o']
    probe_run(link, env, probe_dir)
    linked = (probe_dir / 'linked.o').read_bytes()
    expected = (expected_machine, 2 if bits == 64 else 1, 2 if big_endian else 1, 1)
    if elf_identity(compiled) != expected or elf_identity(linked) != expected:
        raise ValueError('host or wrong-target ELF cannot qualify cross Kconfig')
    return {'architecture': arch, 'dumpmachine': machine_name, 'bits': bits,
            **({'isa': isa} if arch == 'arc' else {}),
            **({'hexagon_isa_qualification': qualification} if arch == 'hexagon' else {}),
            **({'csky_cpu_qualification':csky_cpu} if arch=='csky' else {}),
            **({'xtensa_core_qualification':xtensa_core} if arch=='xtensa' else {}),
            'endian': 'big' if big_endian else 'little', 'elf_machine': expected_machine,
            'compile_argv': argv, 'link_argv': link, 'probe_source_sha256': fixed.digest(PROBE_SOURCE),
            'compiled_sha256': fixed.digest(compiled), 'linked_sha256': fixed.digest(linked)}


def cross_tools(arch: str, tool_path: str, env: dict, root: Path) -> dict:
    prefix, machine_name, _, cls, _, _ = ARCH[arch]
    if arch == 'hexagon':
        identities={}
        for name in ('clang','ld.lld','llvm-ar','llvm-nm','llvm-objcopy','llvm-objdump','llvm-readelf','llvm-strip'):
            path=shutil.which(name,path=tool_path)
            if not path:
                raise ValueError(f'missing real LLVM target tool: {name}')
            identities[name]={'name':name,'sha256':fixed.digest(Path(path).resolve().read_bytes()),
                              'version':probe_run([name,'--version'],env,root).decode().splitlines()[0]}
        return {'target_triple': machine_name,'backend':'LLVM_HEXAGON','tools':identities,
                'default_elf_probe':target_probe(arch,env,root,32,False)}
    if arch == 'um' and probe_run(['uname','-m'],env,root).decode().strip()!='x86_64':
        raise ValueError('native x86_64 UML host required')
    identities = {}
    for tool in CROSS_TOOLS:
        name = prefix + tool
        path = shutil.which(name, path=tool_path)
        if not path:
            raise ValueError(f'missing genuine cross tool: {name}')
        raw = Path(path).resolve(strict=True).read_bytes()
        version = probe_run([name, '--version'], env, root).decode('utf-8', 'strict').splitlines()[0]
        identities[tool] = {'name': name, 'sha256': fixed.digest(raw), 'version': version}
    got = probe_run([prefix + 'gcc', '-dumpmachine'], env, root).decode().strip()
    if got != machine_name:
        raise ValueError('cross GCC target triple differs')
    internals = {}
    for tool in ('cc1', 'as', 'ld', 'collect2'):
        actual = probe_run([prefix + 'gcc', '-print-prog-name=' + tool], env, root).decode().strip()
        p = Path(actual)
        if not p.is_absolute():
            resolved = shutil.which(actual, path=tool_path)
            if not resolved:
                raise ValueError(f'cross GCC internal tool unavailable: {tool}')
            p = Path(resolved)
        if p.is_file():
            internals[tool] = fixed.digest(p.resolve().read_bytes())
        else:
            raise ValueError(f'cross GCC internal tool unavailable: {tool}')
    default_probe = target_probe(arch, env, root, 64 if cls == 2 else 32, arch in ('s390','sparc64','m68k','parisc','parisc64','openrisc','xtensa'))
    return {'target_triple': got, 'prefix': prefix, 'tools': identities,
            'compiler_internal_sha256': internals, 'default_elf_probe': default_probe}


def dependencies(data: bytes, arch: str) -> list[str]:
    lines = data.decode('utf-8', 'strict').split('\n')
    if lines.count('deps_config := \\') != 1:
        raise ValueError('missing/duplicate generated dependency assignment')
    start = lines.index('deps_config := \\') + 1
    end = lines.index('$(autoconfig): $(deps_config)', start)
    body = lines[start:end]
    if not body or body[-1] != '':
        raise ValueError('unterminated dependency assignment')
    out = []
    seen = set()
    for line in body[:-1]:
        match = fixed.DEP.fullmatch(line)
        if not match:
            raise ValueError('unparsed generated Kconfig dependency')
        path = match.group(1)
        p = PurePosixPath(path)
        if p.is_absolute() or '..' in p.parts or str(p) != path or path in seen:
            raise ValueError('unsafe or duplicate generated dependency path')
        out.append(path)
        seen.add(path)
    if not out or out[0] != 'Kconfig' or f'arch/{source_arch(arch)}/Kconfig' not in seen:
        raise ValueError('missing requested evaluated architecture root')
    return out


def check_profile(dotconfig: bytes, autoconf: bytes, cmd: bytes, arch: str,
                  source: Path, tracked: dict) -> dict:
    prefix, _, _, _, symbol, _ = ARCH[arch]
    dot = fixed.parse_dotconfig(dotconfig)
    auto = fixed.parse_autoconf(autoconf)
    if {k: v for k, v in dot.items() if v is not None} != auto:
        raise ValueError('Kbuild auto.conf disagrees with resolved .config')
    if dot.get(symbol) != 'y':
        raise ValueError('resolved architecture contradicts target compiler request')
    for other, (_, _, _, _, other_symbol, _) in ARCH.items():
        if other != arch and other_symbol != symbol and dot.get(other_symbol) == 'y':
            raise ValueError('conflicting resolved architecture identity')
    bits = 64 if dot.get('CONFIG_64BIT') == 'y' else 32
    if arch == 'arm64' and bits != 64 or arch == 'arm' and bits != 32:
        raise ValueError('resolved architecture width differs')
    if arch == 'riscv':
        rv32, rv64 = dot.get('CONFIG_ARCH_RV32I') == 'y', dot.get('CONFIG_ARCH_RV64I') == 'y'
        if rv32 == rv64 or rv64 != (bits == 64) or (dot.get('CONFIG_32BIT') == 'y') != rv32:
            raise ValueError('RISC-V resolved ISA/width differs')
    if arch == 'powerpc' and (dot.get('CONFIG_PPC64') == 'y') != (bits == 64):
        raise ValueError('PowerPC resolved width inconsistent')
    if arch in ('mips', 'loongarch') and (dot.get('CONFIG_32BIT') == 'y') != (bits == 32):
        raise ValueError('resolved 32/64-bit width inconsistent')
    if arch == 's390' and bits != 64:
        raise ValueError('s390x width inconsistent')
    big = dot.get('CONFIG_CPU_BIG_ENDIAN') == 'y'
    isa = None
    if arch == 'alpha' and (bits != 64 or big):
        raise ValueError('resolved Alpha width/endian differs')
    if arch == 'sparc64' and (bits != 64 or not big or dot.get('CONFIG_SPARC64') != 'y'):
        raise ValueError('resolved SPARC64 width/endian differs')
    if arch == 'm68k' and (bits != 32 or not big):
        raise ValueError('resolved m68k width/endian differs')
    if arch == 'parisc' and not big:
        raise ValueError('resolved PA-RISC endian differs')
    if arch == 'parisc64' and (bits != 64 or not big):
        raise ValueError('resolved PA-RISC64 width/endian differs')
    if arch == 'openrisc' and (bits != 32 or not big):
        raise ValueError('resolved OpenRISC width/endian differs')
    if arch == 'nios2' and (bits != 32 or big):
        raise ValueError('resolved Nios II width/endian differs')
    if arch == 'microblaze' and (bits != 32 or (dot.get('CONFIG_CPU_LITTLE_ENDIAN') == 'y') == big):
        raise ValueError('resolved MicroBlaze width/endian differs')
    if arch == 'um':
        if big or dot.get('CONFIG_UML_X86')!='y' or (dot.get('CONFIG_X86_64')=='y')!=(bits==64) or (dot.get('CONFIG_X86_32')=='y')!=(bits==32):
            raise ValueError('native UML x86 identity differs')
    if arch == 'hexagon':
        if bits!=32 or big:
            raise ValueError('Hexagon width/endian inconsistent')
        isa=dot.get('CONFIG_HEXAGON_ARCH_VERSION')
        if not isinstance(isa,str) or re.fullmatch(r'[0-9]+',isa) is None:
            raise ValueError('Hexagon ISA version missing')
    if arch == 'csky':
        cpus=[x for x in ('ck610','ck807','ck810','ck860') if dot.get('CONFIG_CPU_'+x.upper())=='y']
        if bits!=32 or big or len(cpus)!=1:
            raise ValueError('resolved CSKY CPU/width/endian differs')
        isa=cpus[0]
        assembler_cpu=isa+''.join(flag for key,flag in [('CONFIG_CPU_HAS_FPU','f'),('CONFIG_CPU_HAS_VDSP','v'),('CONFIG_CPU_HAS_TEE','t')] if dot.get(key)=='y')
    if arch == 'xtensa':
        variant=dot.get('CONFIG_XTENSA_VARIANT_NAME')
        if bits!=32 or not isinstance(variant,str) or re.fullmatch(r'[a-zA-Z0-9_]+',variant) is None:
            raise ValueError('resolved Xtensa variant differs')
        isa=variant
        core=f'arch/xtensa/variants/{isa}/include/variant/core.h'
        if core not in tracked:
            raise ValueError('Xtensa variant header not pinned')
        fixed.verify_file(source,core,tracked[core])
        if (dot.get('CONFIG_CPU_LITTLE_ENDIAN')=='y')==big:
            raise ValueError('Xtensa endian options disagree')
    if arch == 'sh' and (bits != 32 or (dot.get('CONFIG_CPU_LITTLE_ENDIAN') == 'y') == big):
        raise ValueError('resolved SuperH width/endian differs')
    if arch == 'arc':
        compact, v2 = dot.get('CONFIG_ISA_ARCOMPACT') == 'y', dot.get('CONFIG_ISA_ARCV2') == 'y'
        if bits != 32 or compact == v2:
            raise ValueError('resolved ARC ISA/width differs')
        isa = 'arcv2' if v2 else 'arcompact'
    if arch == 's390' and not big:
        raise ValueError('s390x endian inconsistent')
    if arch in ('powerpc', 'mips') and (dot.get('CONFIG_CPU_LITTLE_ENDIAN') == 'y') == big:
        raise ValueError('resolved endian options inconsistent')
    lines = cmd.decode('utf-8', 'strict').splitlines()
    cc,ld=target_names(arch)
    guards=[('ARCH',arch),('CC',cc),('LD',ld)]
    if arch=='um':
        guards += [('SUBARCH','x86'),('HEADER_ARCH','x86')]
    elif arch=='hexagon':
        guards += [('CLANG_FLAGS','--target=hexagon-linux-musl -fintegrated-as -Werror=unknown-warning-option -Werror=ignored-optimization-argument -Werror=option-ignored -Werror=unused-command-line-argument')]
    for key, value in guards:
        if f'ifneq "$({key})" "{value}"' not in lines:
            raise ValueError(f'generated dependency file did not bind {key}')
    deps = dependencies(cmd, arch)
    rows = []
    for path in deps:
        entry = tracked.get(path)
        if not entry or entry[0] not in ('100644', '100755') or entry[1] != 'blob':
            raise ValueError('evaluated include is not a pinned regular blob')
        fixed.verify_file(source, path, entry)
        rows.append({'path': path, 'oid': entry[2]})
    return {'counts': {'serialized_symbols': len(dot), 'active_assignments': len(auto),
                       'explicit_unset': sum(v is None for v in dot.values()),
                       'y': sum(v == 'y' for v in auto.values()), 'm': sum(v == 'm' for v in auto.values()),
                       'parsed_include_files': len(rows)},
            'resolved_bits': bits, 'resolved_endian': 'big' if big else 'little',
            **({'resolved_isa': isa} if isa else {}),
            **({'resolved_assembler_cpu':assembler_cpu} if arch=='csky' else {}),
            'config_sha256': fixed.digest(dotconfig), 'auto_conf_sha256': fixed.digest(autoconf),
            'dependency_cmd_sha256': fixed.digest(cmd), 'dependencies_sha256': fixed.digest(fixed.json_bytes(rows)),
            'resolved_map_sha256': fixed.digest(fixed.json_bytes(dot)), 'dependencies': rows, 'resolved_map': dot}


def observed_defconfig_merges(arch: str, stdout: bytes, source: Path, tracked: dict) -> list[dict]:
    """Read original merge_config.sh observed source fragments, not a guessed target file."""
    if arch not in GENERATED_DEFCONFIGS:
        return []
    result = []
    for line in stdout.decode('utf-8', 'strict').splitlines():
        using = re.fullmatch(r'Using (.+) as base', line)
        merging = re.fullmatch(r'Merging (.+)', line)
        if not using and not merging:
            continue
        path = Path((using or merging).group(1))
        if not path.is_absolute():
            raise ValueError('nonabsolute observed original merge fragment')
        try:
            rel = path.relative_to(source).as_posix()
        except ValueError:
            # At this pin the MIPS board helper filters generated Using
            # lines; all observed Using/Merging rows must be source inputs.
            raise ValueError('observed original merge fragment escaped pinned source') from None
        if not rel.startswith(f'arch/{arch}/configs/') or rel not in tracked:
            raise ValueError('unexpected original generated defconfig source fragment')
        entry = tracked[rel]
        if entry[0] not in ('100644', '100755') or entry[1] != 'blob':
            raise ValueError('generated defconfig fragment is not pinned regular source')
        fixed.verify_file(source, rel, entry)
        result.append({'role': 'base' if using else 'merge', 'path': rel, 'oid': entry[2]})
    required = {p for p in GENERATED_DEFCONFIGS[arch] if p.startswith(f'arch/{arch}/configs/')}
    if not required <= {r['path'] for r in result}:
        raise ValueError('original generated defconfig fragments were not observed in merge output')
    return result


def run_make(source: Path, output: Path, arch: str, target: str, env: dict,
             logs: Path, timeout: int) -> dict:
    prefix = ARCH[arch][0]
    if arch in ('um','hexagon'):
        argv=['make','-C',str(source),f'O={output}',f'ARCH={arch}',
              *(['LLVM=1'] if arch=='hexagon' else []),'HOSTCC=gcc','V=1',target]
    elif arch in EARLIER_ARCHES:
        # Keep the exact already qualified ARM/RISC-V entrypoint unchanged.
        argv = ['make', '-C', str(source), f'O={output}', f'ARCH={arch}', f'CROSS_COMPILE={prefix}',
                f'CC={prefix}gcc', 'HOSTCC=gcc', *[f'{n.upper()}={prefix}{n}' for n in CROSS_TOOLS[1:] if n != 'as'],
                'V=1', target]
    else:
        # Let original Kbuild derive target tools. For example, PowerPC may
        # add --synthetic to NM; command-line NM must not suppress that.
        argv = ['make', '-C', str(source), f'O={output}', f'ARCH={arch}', f'CROSS_COMPILE={prefix}',
                'HOSTCC=gcc', 'V=1', target]
    with subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          stdin=subprocess.DEVNULL, start_new_session=True) as proc:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            stdout, stderr = proc.communicate()
            (logs / f'{target}.log').write_bytes(stdout + b'\n--- STDERR ---\n' + stderr)
            raise ValueError(f'original cross Kbuild target timed out: {arch}/{target}') from None
        (logs / f'{target}.log').write_bytes(stdout + b'\n--- STDERR ---\n' + stderr)
        if proc.returncode:
            raise ValueError(f'original cross Kbuild target failed: {arch}/{target}, see local log')
    if target == 'defconfig':
        if arch in GENERATED_DEFCONFIGS:
            # The pinned Kbuild chooses a generated target, not a nonexistent
            # arch/.../configs/<target> file. Keep the original merge path.
            target_name = ARCH[arch][5].encode()
            markers = [b'make -f '+str(source/'Makefile').encode()+b' '+target_name,
                       b'scripts/kconfig/merge_config.sh', b'scripts/kconfig/conf  --olddefconfig Kconfig']
            markers += [p.encode() for p in GENERATED_DEFCONFIGS[arch] if not p.endswith('Makefile.defconf')]
            if any(marker not in stdout for marker in markers):
                raise ValueError('Kbuild generated defconfig merge route not observed')
        else:
            expected = f'--defconfig=arch/{source_arch(arch)}/configs/{ARCH[arch][5]} Kconfig'.encode()
            if expected not in stdout:
                raise ValueError('Kbuild defconfig did not invoke the original architecture definition')
    return {'argv': [a.replace(str(source), '<LINUX>').replace(str(output), '<OUT>') for a in argv],
            'exit_code': proc.returncode, 'stdout_sha256': fixed.digest(stdout), 'stderr_sha256': fixed.digest(stderr),
            'stdout_bytes': len(stdout), 'stderr_bytes': len(stderr)}


def qualify(source: Path, out: Path, arch: str, profiles: list[str], tool_path: str,
            bison_data: str | None, python_path: str | None, lib_path: str | None,
            timeout: int, hexagon_isa_version: int | None = None) -> dict:
    if hexagon_isa_version is not None and (arch!='hexagon' or not 1<=hexagon_isa_version<=999):
        raise ValueError('explicit Hexagon ISA version only applies to Hexagon')
    if arch not in ARCH:
        raise ValueError('target architecture not yet qualified by this gate')
    if not profiles or len(profiles) != len(set(profiles)) or not set(profiles) <= set(fixed.PROFILES):
        raise ValueError('unsupported or duplicate profile')
    if not 1 <= timeout <= 300:
        raise ValueError('per-target timeout is outside bounded range')
    source = source.resolve(strict=True)
    out = out.resolve()
    if out == source or source in out.parents or out in source.parents or out.exists():
        raise ValueError('output must be a fresh separate directory')
    tracked, source_report = fixed.verify_source(source)
    rows = {r['path']: r['oid'] for r in source_report['rows']}
    necessary = {f'arch/{source_arch(arch)}/Makefile'}
    if arch in GENERATED_DEFCONFIGS:
        necessary.update(GENERATED_DEFCONFIGS[arch])
        if arch == 'mips':
            necessary.update(p for p in tracked if p.startswith('arch/mips/configs/generic/board-') and p.endswith('.config'))
    else:
        necessary.add(f'arch/{source_arch(arch)}/configs/{ARCH[arch][5]}')
    if hexagon_isa_version is not None:
        necessary.add('scripts/config')
    if not necessary <= set(rows):
        raise ValueError('selected target Kbuild source inputs not materialized: ' + ', '.join(sorted(necessary-set(rows))))
    if arch=='um' and not {'arch/x86/Makefile.um','arch/x86/um/Kconfig','arch/um/Makefile-skas','arch/um/Makefile-os-Linux'} <= set(rows):
        raise ValueError('native UML source bindings missing')
    if arch=='hexagon' and 'scripts/Makefile.clang' not in rows:
        raise ValueError('pinned LLVM target mapping missing')
    out.mkdir(parents=True)
    (out / 'home').mkdir()
    env, host_tools = fixed.build_env(tool_path, out / 'home', bison_data, python_path)
    if lib_path:
        dirs = [Path(p).resolve(strict=True) for p in lib_path.split(os.pathsep)]
        if not dirs or not all(p.is_dir() for p in dirs):
            raise ValueError('invalid cross host library input directory')
        env['LD_LIBRARY_PATH'] = os.pathsep.join(map(str, dirs))
        host_tools['cross_library_dirs_sha256'] = fixed.digest(fixed.json_bytes([
            [i, p.relative_to(d).as_posix(), fixed.digest(p.read_bytes())]
            for i, d in enumerate(dirs) for p in sorted(d.rglob('*')) if p.is_file()]))
    (out / 'probe').mkdir()
    toolchain = cross_tools(arch, tool_path, env, out / 'probe')
    (out / 'materialized-source.json').write_bytes(fixed.json_bytes(source_report))
    results = []
    oracle = None
    for profile in profiles:
        root = out / arch / profile
        initial, cold = root / 'initial', root / 'cold'
        for d in (initial, cold, root / 'logs', root / 'cold-logs', root / 'initial-home', root / 'cold-home'):
            d.mkdir(parents=True)
        initial_env, cold_env = {**env, 'HOME': str(root / 'initial-home')}, {**env, 'HOME': str(root / 'cold-home')}
        commands = [run_make(source, initial, arch, profile, initial_env, root / 'logs', timeout)]
        merges = observed_defconfig_merges(arch, (root/'logs'/f'{profile}.log').read_bytes().split(b'\n--- STDERR ---\n',1)[0], source, tracked) if profile == 'defconfig' else []
        conf = initial / 'scripts/kconfig/conf'
        original = (initial / '.config').read_bytes()
        explicit_seed=None
        if hexagon_isa_version is not None:
            (root/'original-unseeded.config').write_bytes(original)
            seed_command=[str(source/'scripts/config'),'--file',str(initial/'.config'),'--set-val','HEXAGON_ARCH_VERSION',str(hexagon_isa_version)]
            result=subprocess.run(seed_command,env=initial_env,capture_output=True,timeout=30)
            (root/'logs'/'explicit-seed.log').write_bytes(result.stdout+b'\n--- STDERR ---\n'+result.stderr)
            if result.returncode:
                raise ValueError('original Linux scripts/config explicit seed failed')
            seeded=(initial/'.config').read_bytes()
            (root/'requested-seed.config').write_bytes(seeded)
            expected=fixed.parse_dotconfig(original);expected['CONFIG_HEXAGON_ARCH_VERSION']=str(hexagon_isa_version)
            if fixed.parse_dotconfig(seeded)!=expected:
                raise ValueError('explicit Hexagon seed modified another input symbol')
            commands.append(run_make(source,initial,arch,'olddefconfig',initial_env,root/'logs',timeout))
            original=(initial/'.config').read_bytes()
            if fixed.parse_dotconfig(original).get('CONFIG_HEXAGON_ARCH_VERSION')!=str(hexagon_isa_version):
                raise ValueError('original Kconfig did not preserve requested explicit ISA version')
            explicit_seed={'original_unseeded_sha256':fixed.digest((root/'original-unseeded.config').read_bytes()),
                           'requested_seed_sha256':fixed.digest(seeded),'requested_isa_version':hexagon_isa_version,
                           'scripts_config_oid':rows['scripts/config'],
                           'command':['<LINUX>/scripts/config','--file','<OUT>/.config','--set-val','HEXAGON_ARCH_VERSION',str(hexagon_isa_version)]}
        commands.append(run_make(source, initial, arch, 'syncconfig', initial_env, root / 'logs', timeout))
        auto = (initial / 'include/config/auto.conf').read_bytes()
        cmd = (initial / 'include/config/auto.conf.cmd').read_bytes()
        if (initial / '.config').read_bytes() != original:
            raise ValueError('syncconfig changed original .config')
        summary = check_profile(original, auto, cmd, arch, source, tracked)
        actual_probe = target_probe(arch, env, root, summary['resolved_bits'], summary['resolved_endian'] == 'big', summary.get('resolved_isa'),source,summary.get('resolved_assembler_cpu'))
        (cold / '.config').write_bytes(original)
        cold_commands = [run_make(source, cold, arch, 'olddefconfig', cold_env, root / 'cold-logs', timeout),
                         run_make(source, cold, arch, 'syncconfig', cold_env, root / 'cold-logs', timeout)]
        cold_config = (cold / '.config').read_bytes()
        cold_auto = (cold / 'include/config/auto.conf').read_bytes()
        cold_cmd = (cold / 'include/config/auto.conf.cmd').read_bytes()
        if (cold_config, cold_auto, cold_cmd) != (original, auto, cmd):
            raise ValueError('cold original Kbuild raw outputs differ')
        rebound = check_profile(cold_config, cold_auto, cold_cmd, arch, source, tracked)
        if rebound != summary:
            raise ValueError('cold target evaluation differs')
        (root / 'resolved-map.json').write_bytes(fixed.json_bytes(summary.pop('resolved_map')))
        (root / 'evaluated-dependencies.json').write_bytes(fixed.json_bytes(summary.pop('dependencies')))
        if oracle is None:
            oracle_run = run_make(source, initial, arch, 'testconfig', initial_env, root / 'logs', timeout)
            log = (root / 'logs/testconfig.log').read_text(errors='strict')
            if not re.search(r'collected 21 items\b', log) or not re.search(r'=+\s+21 passed\s+in [0-9.]+s\s+=+', log) or re.search(r'\b\d+ (?:failed|skipped|xfailed|xpassed|errors?)\b', log):
                raise ValueError('original Kconfig testconfig did not pass exact 21-case roster')
            oracle = {'collected': 21, 'passed': 21, 'command': oracle_run, 'conf_sha256': fixed.digest(conf.read_bytes())}
        results.append({'arch': arch, 'srcarch': source_arch(arch), 'profile': profile, **summary,
                        'actual_target_elf_probe': actual_probe,
                        **({'explicit_hexagon_seed':explicit_seed} if explicit_seed is not None else {}),
                        'observed_original_defconfig_merges': merges,
                        'conf_sha256': fixed.digest(conf.read_bytes()),
                        'cold_conf_sha256': fixed.digest((cold / 'scripts/kconfig/conf').read_bytes()),
                        'cold_config_sha256': rebound['config_sha256'], 'cold_auto_conf_sha256': rebound['auto_conf_sha256'],
                        'cold_dependency_cmd_sha256': rebound['dependency_cmd_sha256'],
                        'cold_raw_outputs_equal': True, 'cold_map_equal': True, 'cold_dependencies_equal': True,
                        'commands': commands, 'cold_commands': cold_commands})
    _, after = fixed.verify_source(source)
    if after['materialized_sha256'] != source_report['materialized_sha256']:
        raise ValueError('pinned source mutated during cross evaluation')
    mismatch=(arch=='hexagon' and any(not row['actual_target_elf_probe']['hexagon_isa_qualification']['exact_isa_match'] for row in results))
    xtensa_hold=arch=='xtensa' and any(not row['actual_target_elf_probe']['xtensa_core_qualification']['exact_core_match'] for row in results)
    report = {'schema': 'heptakernel.linux-kconfig-evaluated-cross.v1', 'linux_commit': fixed.COMMIT,
              'linux_root_tree': fixed.TREE, 'status': 'PARTIAL_EVALUATED_HEXAGON_FALLBACK_HOLD' if mismatch else ('PARTIAL_EVALUATED_XTENSA_CORE_HOLD' if xtensa_hold else ('PARTIAL_EVALUATED_HEXAGON_EXPLICIT_VERSION_PROFILE' if hexagon_isa_version is not None else 'PARTIAL_EVALUATED_BOUND_CROSS_KBUILD_PROFILES')),
              'inventory_complete': False, 'full_rewrite_complete': False,
              'architecture_directory_covered': source_arch(arch), 'requested_arch': arch, 'profiles': profiles,
              'source_materialized_sha256': source_report['materialized_sha256'],
              'materialized_leaves': source_report['materialized_leaves'],
              'kconfig_candidate_paths_materialized': source_report['kconfig_candidates'],
              'original_defconfig_target': ARCH[arch][5],
              'original_defconfig_generated_target': arch in GENERATED_DEFCONFIGS,
              'original_defconfig_input_blobs': {p: rows[p] for p in sorted(necessary)},
              'host_tools': host_tools, 'target_toolchain': toolchain, 'upstream_testconfig': oracle, 'results': results,
              'limitations': ['Target ELF compilation/link only validates architecture/width/endian, not a Linux kernel build',
                              'Actual pinned Kconfig profiles, not all user options or HIA implementation',
                              'This architecture requires the explicitly identified real cross target toolchain']}
    (out / 'report.json').write_bytes(fixed.json_bytes(report))
    return report


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--arch', choices=ARCH, required=True)
    p.add_argument('--profile', action='append', choices=fixed.PROFILES)
    p.add_argument('--tool-path', default=os.environ.get('PATH', os.defpath))
    p.add_argument('--bison-data')
    p.add_argument('--pytest-path')
    p.add_argument('--cross-library-path')
    p.add_argument('--timeout', type=int, default=120)
    p.add_argument('--hexagon-isa-version',type=int)
    a = p.parse_args()
    try:
        report = qualify(a.source, a.out, a.arch, a.profile or list(fixed.PROFILES), a.tool_path,
                         a.bison_data, a.pytest_path, a.cross_library_path, a.timeout, a.hexagon_isa_version)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f'REJECT: {exc}', file=sys.stderr)
        return 1
    print(json.dumps({'status': report['status'], 'arch': a.arch, 'profiles': len(report['results']),
                      'original_tests_passed': report['upstream_testconfig']['passed']}))
    return 2 if report['status'].endswith('_HOLD') else 0


if __name__ == '__main__':
    sys.exit(main())
