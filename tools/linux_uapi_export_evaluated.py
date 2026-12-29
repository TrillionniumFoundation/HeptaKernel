#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Evaluate actual pinned Linux headers_install and target compile consumption.

A userspace header export is not syscall compatibility, driver functionality,
Linux boot, or HIA implementation. This lane preserves that scope.
"""
from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path, PurePosixPath
import shlex
import shutil
import signal
import subprocess
import sys

import linux_kconfig_evaluated as fixed
import linux_kconfig_evaluated_cross as cross

# SRCARCH, compiler, real target ELF machine/class/endian, __NR_read, flags.
PROFILE = {
    'x86_64': ('x86', 'gcc', 62, 2, 1, 0, ('-m64',)),
    'i386': ('x86', 'gcc', 3, 1, 1, 3, ('-m32',)),
    'arm64': ('arm64', 'aarch64-linux-gnu-gcc', 183, 2, 1, 63, ()),
    'riscv': ('riscv', 'riscv64-linux-gnu-gcc', 243, 2, 1, 63, ('-march=rv64imac','-mabi=lp64')),
    'arm': ('arm', 'arm-linux-gnueabihf-gcc', 40, 1, 1, 3, ('-marm',)),
    'powerpc': ('powerpc','powerpc64le-linux-gnu-gcc',21,2,1,3,('-m64','-mlittle-endian')),
    's390': ('s390','s390x-linux-gnu-gcc',22,2,2,3,('-m64',)),
    'mips': ('mips','mips64el-linux-gnuabi64-gcc',8,2,1,5000,('-march=mips64r2','-mabi=64','-EL')),
    'loongarch': ('loongarch','loongarch64-linux-gnu-gcc',258,2,1,63,('-mabi=lp64d',)),
    'alpha': ('alpha','alpha-linux-gnu-gcc',36902,2,1,3,()),
    'sparc64': ('sparc','sparc64-linux-gnu-gcc',43,2,2,3,('-m64',)),
    'm68k': ('m68k','m68k-linux-gnu-gcc',4,1,2,3,()),
    'parisc': ('parisc','hppa-linux-gnu-gcc',15,1,2,3,()),
    'sh': ('sh','sh4-linux-gnu-gcc',42,1,1,3,('-ml',)),
    'arc': ('arc','arc-linux-gnu-gcc',195,1,1,63,('-mcpu=archs','-mlittle-endian')),
    'parisc64': ('parisc','hppa64-linux-gnu-gcc',15,2,2,3,()),
    'openrisc': ('openrisc','or1k-elf-gcc',92,1,2,63,()),
    'nios2': ('nios2','nios2-buildroot-linux-gnu-gcc',113,1,1,63,()),
    'microblaze': ('microblaze','microblazeel-buildroot-linux-gnu-gcc',189,1,1,3,('-mlittle-endian',)),
    'csky': ('csky','csky-linux-gcc',252,1,1,63,('-mcpu=ck807','-mlittle-endian','-msoft-float','-mdiv','-mno-stack-size')),
    'um': ('x86','gcc',62,2,1,0,('-m64',)),
    'hexagon': ('hexagon','clang',164,1,1,63,('--target=hexagon-linux-musl','-mv60')),

}
HEADER_ONLY_PROFILES = {'xtensa':'xtensa'}
READ_SOURCE = {
    'powerpc': (('arch/powerpc/kernel/syscalls/syscall.tbl',r'^3\s+common\s+read\s+sys_read(?:\s|$)'),),
    's390': (('arch/s390/kernel/syscalls/syscall.tbl',r'^3\s+common\s+read\s+sys_read(?:\s|$)'),),
    'mips': (('arch/mips/kernel/syscalls/syscall_n64.tbl',r'^0\s+n64\s+read\s+sys_read(?:\s|$)'),
             ('arch/mips/include/uapi/asm/unistd.h',r'^#define\s+__NR_Linux\s+5000(?:\s|$)')),
    'loongarch': (('include/uapi/asm-generic/unistd.h',r'^#define\s+__NR_read\s+63(?:\s|$)'),),
    **{arch:((f'arch/{src}/kernel/syscalls/syscall.tbl',r'^3\s+common\s+read\s+sys_read(?:\s|$)'),)
       for arch,src in [('alpha','alpha'),('sparc64','sparc'),('m68k','m68k'),('parisc','parisc'),('sh','sh')]},
    'arc': (('scripts/syscall.tbl',r'^63\s+common\s+read\s+sys_read(?:\s|$)'),),
    'parisc64': (('arch/parisc/kernel/syscalls/syscall.tbl',r'^3\s+common\s+read\s+sys_read(?:\s|$)'),),
    **{arch:(('scripts/syscall.tbl',r'^63\s+common\s+read\s+sys_read(?:\s|$)'),) for arch in ('openrisc','nios2','csky','hexagon')},
    'microblaze': (('arch/microblaze/kernel/syscalls/syscall.tbl',r'^3\s+common\s+read\s+sys_read(?:\s|$)'),),
    'um': (('arch/x86/entry/syscalls/syscall_64.tbl',r'^0\s+common\s+read\s+sys_read(?:\s|$)'),),
    'xtensa': (('arch/xtensa/kernel/syscalls/syscall.tbl',r'^12\s+common\s+read\s+sys_read(?:\s|$)'),),
}


def source_read_binding(source: Path, arch: str, tracked: dict) -> list[dict]:
    rows=[]
    for rel,pattern in READ_SOURCE.get(arch,()):
        if rel not in tracked:
            raise ValueError('pinned read syscall source not tracked')
        fixed.verify_file(source,rel,tracked[rel])
        raw=(source/rel).read_bytes()
        found=[line for line in raw.decode('utf-8').splitlines() if re.search(pattern,line)]
        if len(found)!=1:
            raise ValueError('original read syscall source constant differs')
        rows.append({'path':rel,'git_blob':tracked[rel][2],'source_line':found[0]})
    return rows


PROBE = b'''#include <linux/types.h>
#include <linux/stat.h>
#include <linux/utsname.h>
#include <asm/unistd.h>
_Static_assert(sizeof(__u64) == 8, "Linux __u64 width");
_Static_assert(sizeof(struct statx) == 256, "Linux statx UAPI layout size");
_Static_assert(sizeof(struct new_utsname) == 390, "Linux new_utsname UAPI layout size");
_Static_assert(__NR_read == EXPECTED_NR_READ, "arch read syscall table constant");
int hepta_uapi_header_probe(void) { return __NR_read; }
'''
HOST_TOOLS = ('make','gcc','ld','as','ar','nm','objcopy','objdump','readelf','strip','sh','bash','rsync','perl','sed','awk','find','python3')


def source_admission(source: Path, arch: str) -> tuple[dict, dict, dict]:
    tracked, materialized = fixed.verify_source(source)
    srcarch = PROFILE[arch][0] if arch in PROFILE else HEADER_ONLY_PROFILES[arch]
    physical = {p for p in tracked if p.startswith('include/uapi/') or p.startswith(f'arch/{srcarch}/include/uapi/')}
    present = {r['path'] for r in materialized['rows']}
    required = physical | {'include/asm-generic/Kbuild', f'arch/{srcarch}/Makefile',
                           'scripts/Makefile.headersinst', 'scripts/headers_install.sh', 'scripts/unifdef.c'}
    # Only require optional Kbuild files that actually exist at this pin.
    required |= {p for p in ('arch/Kbuild', f'arch/{srcarch}/include/asm/Kbuild',
                              f'arch/{srcarch}/include/uapi/asm/Kbuild') if p in tracked}
    if arch=='um':
        required |= {'arch/um/Makefile','arch/x86/Makefile.um','arch/um/Makefile-skas','arch/um/Makefile-os-Linux'}
    if not required <= present:
        raise ValueError('original UAPI/Kbuild source subset incomplete: ' + ', '.join(sorted(required-present)[:4]))
    candidate_headers = {p for p in physical if p.endswith('.h')}
    binding=source_read_binding(source,arch,tracked)
    return tracked, materialized, {'source_lexical_uapi_header_paths': len(candidate_headers),
                                  'source_uapi_leaf_paths': len(physical), 'srcarch': srcarch,
                                  **({'read_syscall_original_source_bindings':binding} if binding else {})}


def environment(tool_path: str, home: Path, lib_path: str | None) -> tuple[dict, dict]:
    env={'PATH':tool_path,'HOME':str(home),'LC_ALL':'C','LANG':'C','TZ':'UTC','PYTHONDONTWRITEBYTECODE':'1'}
    identities={}
    if lib_path:
        dirs=[Path(p).resolve(strict=True) for p in lib_path.split(os.pathsep)]
        if not dirs or not all(p.is_dir() for p in dirs): raise ValueError('invalid host library directories')
        env['LD_LIBRARY_PATH']=os.pathsep.join(map(str,dirs))
        identities['host_library_dirs_sha256']=fixed.digest(fixed.json_bytes([
            [i,p.relative_to(d).as_posix(),fixed.digest(p.read_bytes())]
            for i,d in enumerate(dirs) for p in sorted(d.rglob('*')) if p.is_file()]))
    versioned={'make','gcc','ld','as','ar','nm','objcopy','objdump','readelf','strip','bash','rsync','sed','find','python3'}
    for name in HOST_TOOLS:
        p=shutil.which(name,path=tool_path)
        if not p:raise ValueError(f'missing host UAPI tool: {name}')
        identity={'sha256':fixed.digest(Path(p).resolve().read_bytes())}
        if name in versioned:
            v=subprocess.run([name,'--version'],env=env,capture_output=True,timeout=20)
            if v.returncode or not v.stdout:raise ValueError(f'unidentified host UAPI tool: {name}')
            identity['version']=v.stdout.decode('utf-8','replace').splitlines()[0]
        identities[name]=identity
    return env,identities


def canonical(path: str) -> str:
    p=PurePosixPath(path)
    if p.is_absolute() or '..' in p.parts or str(p)!=path or not p.parts:
        raise ValueError('noncanonical header path')
    return path


def regular(root: Path, rel: str) -> bytes:
    p=PurePosixPath(canonical(rel))
    if any((root / Path(*p.parts[:i])).is_symlink() for i in range(1,len(p.parts)+1)):
        raise ValueError('header input or output is a symlink')
    path=root/rel
    if not path.is_file():raise ValueError('missing physical header: '+rel)
    return path.read_bytes()


def header_map(root: Path, only_headers: bool) -> dict[str,str]:
    rows={}
    for p in sorted(root.rglob('*')):
        if p.is_symlink():raise ValueError('unexpected symlink in header output')
        if p.is_dir():continue
        if p.suffix!='.h':
            if only_headers:raise ValueError('unexpected nonheader installed file')
            continue
        rel=p.relative_to(root).as_posix();rows[rel]=fixed.digest(regular(root,rel))
    if not rows:raise ValueError('headers_install produced no headers')
    return rows


def parse_trace(raw: bytes, source: Path, build: Path, install: Path, arch: str,
                tracked: dict) -> list[dict]:
    srcarch=PROFILE[arch][0] if arch in PROFILE else HEADER_ONLY_PROFILES[arch]
    script=str(source/'scripts/headers_install.sh')
    installed=header_map(install/'include', True)
    exported=header_map(build/'usr/include', False)
    if installed!=exported:raise ValueError('rsync installed headers differ from Kbuild export tree')
    seen={}
    for line in raw.decode('utf-8','strict').splitlines():
        if 'scripts/headers_install.sh ' not in line:continue
        tokens=shlex.split(line)
        if len(tokens)!=4 or Path(tokens[0]).name not in ('sh','bash') or tokens[1]!=script:
            raise ValueError('unparsed original headers_install command')
        inp, dest=tokens[2:]
        if not dest.startswith('usr/include/') or not dest.endswith('.h'):
            raise ValueError('unexpected installed header destination')
        rel=canonical(dest.removeprefix('usr/include/'))
        if rel in seen or rel not in installed:
            raise ValueError('duplicate/missing traced destination')
        if Path(inp).is_absolute():
            try: src=Path(inp).relative_to(source).as_posix()
            except ValueError:raise ValueError('header input escaped pinned source') from None
            canonical(src)
            if not (src.startswith('include/uapi/') or src.startswith(f'arch/{srcarch}/include/uapi/')):
                raise ValueError('unrecognized traced physical UAPI source')
            entry=tracked.get(src)
            if not entry or entry[0] not in ('100644','100755') or entry[1]!='blob':
                raise ValueError('traced physical UAPI header is not regular pinned Git blob')
            fixed.verify_file(source,src,entry)
            raw_input=regular(source,src)
            kind='tracked_uapi';oid=entry[2]
        else:
            src=canonical(inp)
            if not (src.startswith('include/generated/uapi/') or src.startswith(f'arch/{srcarch}/include/generated/uapi/')):
                raise ValueError('unrecognized original generated UAPI input')
            raw_input=regular(build,src);kind='kbuild_generated_uapi';oid=None
        seen[rel]={'installed_path':rel,'source_kind':kind,'input_path':src,'input_git_blob':oid,
                   'input_sha256':fixed.digest(raw_input),'installed_sha256':installed[rel]}
    if set(seen)!=set(installed):raise ValueError('original trace does not account for every installed header')
    return [seen[p] for p in sorted(seen)]


def execute(argv: list[str], env: dict, cwd: Path | None, output: Path, timeout: int,
            source_bytes: bytes | None = None) -> tuple[bytes,bytes]:
    with subprocess.Popen(argv,cwd=cwd,env=env,stdin=subprocess.PIPE if source_bytes is not None else subprocess.DEVNULL,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True) as p:
        try:stdout,stderr=p.communicate(input=source_bytes,timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid,signal.SIGKILL);stdout,stderr=p.communicate();output.write_bytes(stdout+b'\n--- STDERR ---\n'+stderr)
            raise ValueError('original UAPI command timed out') from None
        output.write_bytes(stdout+b'\n--- STDERR ---\n'+stderr)
        if p.returncode:raise ValueError('original UAPI command failed; see local log')
    return stdout,stderr


def code_probe(arch: str, env: dict, stage: Path, installed: Path, timeout: int) -> dict:
    _, compiler, machine, cls, endian, nr, flags=PROFILE[arch]
    # No libc or host headers: consume only the actual exported UAPI tree.
    argv=[compiler,*flags,'-ffreestanding','-fno-pic','-nostdinc','-isystem',str(installed/'include'),
          '-Werror',f'-DEXPECTED_NR_READ={nr}','-x','c','-c','-','-o','uapi-probe.o']
    isa={}
    if arch=='hexagon':
        macros,err=execute([compiler,*flags,'-dM','-E','-x','c','-'],env,stage,stage/'target-v60-macros.log',timeout,b'')
        if b'#define __HEXAGON_ARCH__ 60' not in macros.splitlines():
            raise ValueError('actual Hexagon explicit v60 compiler identity differs')
        (stage/'target-v60-macros.txt').write_bytes(macros)
        isa={'explicit_target_isa_version':60,'actual_target_isa_macros_sha256':fixed.digest(macros)}
    stdout,stderr=execute(argv,env,stage,stage/'uapi-probe.log',timeout,PROBE)
    raw=(stage/'uapi-probe.o').read_bytes()
    if cross.elf_identity(raw)!=(machine,cls,endian,1):
        raise ValueError('UAPI target consumption emitted the wrong ELF architecture')
    return {'elf_machine':machine,'elf_class':cls,'elf_endian':endian,'nr_read':nr,**isa,
            'source_sha256':fixed.digest(PROBE),'object_sha256':fixed.digest(raw),
            'argv':[x.replace(str(installed),'<INSTALL>') for x in argv],
            'stdout_sha256':fixed.digest(stdout),'stderr_sha256':fixed.digest(stderr)}


def run_export(source: Path, root: Path, arch: str, env: dict, tracked: dict, timeout: int) -> dict:
    build,install=root/'build',root/'install';build.mkdir();install.mkdir()
    compiler=PROFILE[arch][1];prefix=compiler.removesuffix('gcc') if arch in cross.ARCH and arch!='hexagon' else ''
    argv=['make','-j2','-C',str(source),f'O={build}',f'ARCH={arch}',f'CROSS_COMPILE={prefix}',
          f'CC={compiler}','HOSTCC=gcc',*(['LLVM=1'] if arch=='hexagon' else []),f'INSTALL_HDR_PATH={install}','V=1','headers_install']
    stdout,stderr=execute(argv,env,None,root/'headers_install.log',timeout)
    if arch=='um' and b'HEADER_ARCH= SRCARCH=x86 headers' not in stdout:
        raise ValueError('original UML header alias was not observed')
    rows=parse_trace(stdout,source,build,install,arch,tracked)
    (root/'rows.json').write_bytes(fixed.json_bytes(rows))
    actual=code_probe(arch,env,root,install,timeout)
    return {'rows':rows,'rows_sha256':fixed.digest(fixed.json_bytes(rows)),
            'installed_tree_sha256':fixed.digest(fixed.json_bytes({r['installed_path']:r['installed_sha256'] for r in rows})),
            'count':len(rows),'physical_inputs':sum(r['source_kind']=='tracked_uapi' for r in rows),
            'generated_inputs':sum(r['source_kind']=='kbuild_generated_uapi' for r in rows),
            'target_consumer':actual,'command':{'argv':[a.replace(str(source),'<LINUX>').replace(str(build),'<BUILD>').replace(str(install),'<INSTALL>') for a in argv],
                                                'exit_code':0,'stdout_sha256':fixed.digest(stdout),'stderr_sha256':fixed.digest(stderr)}}


def qualify(source: Path,out: Path,arch: str,tool_path: str,lib_path: str|None,timeout: int) -> dict:
    if arch not in PROFILE:raise ValueError('unsupported UAPI target profile')
    if not 1<=timeout<=300:raise ValueError('timeout outside bounded range')
    source=source.resolve(strict=True);out=out.resolve()
    if out.exists() or source==out or source in out.parents or out in source.parents:raise ValueError('fresh separate output required')
    tracked,materialized,scope=source_admission(source,arch)
    out.mkdir(parents=True);(out/'home').mkdir()
    env,tools=environment(tool_path,out/'home',lib_path)
    if arch in cross.ARCH:
        (out/'target-toolchain-probe').mkdir()
        target=cross.cross_tools(arch,tool_path,env,out/'target-toolchain-probe')
    else:
        triple=subprocess.check_output(['gcc','-dumpmachine'],env=env,timeout=20).decode().strip()
        if not triple.startswith('x86_64-'):raise ValueError('native x86 compiler target triple differs')
        target={'target_triple':triple,'gcc_sha256':tools['gcc']['sha256']}
    (out/'materialized-source.json').write_bytes(fixed.json_bytes(materialized))
    results=[]
    for stage in ('initial','cold'):
        root=out/stage;root.mkdir();(root/'home').mkdir()
        result=run_export(source,root,arch,{**env,'HOME':str(root/'home')},tracked,timeout)
        results.append(result)
    original,cold=results
    if original['rows']!=cold['rows'] or original['rows_sha256']!=cold['rows_sha256'] or original['installed_tree_sha256']!=cold['installed_tree_sha256']:
        raise ValueError('cold actual UAPI export differs')
    if original['target_consumer']['object_sha256']!=cold['target_consumer']['object_sha256']:
        raise ValueError('target consumption object differs on cold export')
    for row in original['rows']:
        a=regular(out/'initial/install/include',row['installed_path']);b=regular(out/'cold/install/include',row['installed_path'])
        if a!=b:raise ValueError('cold raw installed header differs')
    _,after,_=source_admission(source,arch)
    if after['materialized_sha256']!=materialized['materialized_sha256']:raise ValueError('pinned source mutated during UAPI qualification')
    for row in results:row.pop('rows')
    report={'schema':'heptakernel.linux-uapi-header-export-evaluated.v1','status':'PARTIAL_EVALUATED_ORIGINAL_UAPI_HEADER_EXPORT_HEXAGON_EXPLICIT_V60' if arch=='hexagon' else 'PARTIAL_EVALUATED_ORIGINAL_UAPI_HEADER_EXPORT',
            'linux_commit':fixed.COMMIT,'linux_root_tree':fixed.TREE,'inventory_complete':False,'full_rewrite_complete':False,
            'arch':arch,'srcarch':PROFILE[arch][0],**scope,'source_materialized_sha256':materialized['materialized_sha256'],
            'materialized_leaves':materialized['materialized_leaves'],'host_tools':tools,'target_toolchain':target,
            'initial':original,'cold':cold,'cold_raw_headers_equal':True,'cold_target_object_equal':True,
            'limitations':['Original Linux userspace headers_install output and minimal target consumption only',
                           'Traced generated inputs are original Kbuild products, not tracked Git source blobs',
                           'No syscall execution, ABI behavior, Linux/HIA kernel build, boot or complete architecture coverage']}
    (out/'report.json').write_bytes(fixed.json_bytes(report))
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--arch',choices=PROFILE,required=True);p.add_argument('--tool-path',default=os.environ.get('PATH',os.defpath));p.add_argument('--host-library-path');p.add_argument('--timeout',type=int,default=180);a=p.parse_args()
    try:r=qualify(a.source,a.out,a.arch,a.tool_path,a.host_library_path,a.timeout)
    except (ValueError,OSError,subprocess.SubprocessError) as exc:print(f'REJECT: {exc}',file=sys.stderr);return 1
    print(json.dumps({'status':r['status'],'arch':a.arch,'installed_headers':r['initial']['count'],'physical_inputs':r['initial']['physical_inputs'],'generated_inputs':r['initial']['generated_inputs']}));return 0


if __name__=='__main__':sys.exit(main())
