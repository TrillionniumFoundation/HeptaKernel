#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original ARCH=sparc SPARC32 (v8 target probe), independent from sparc64."""
import argparse
from pathlib import Path
import os,re,subprocess
import linux_kconfig_evaluated as fixed
import linux_kconfig_evaluated_cross as cross
TARGET='sparc32_defconfig'
SEED='arch/sparc/configs/'+TARGET
def run_make(source,out,target,env,log):
    argv=['make','-C',str(source),f'O={out}','ARCH=sparc','CROSS_COMPILE=sparc64-linux-gnu-','HOSTCC=gcc','V=1',target]
    p=subprocess.run(argv,env=env,capture_output=True,timeout=180)
    log.write_bytes(p.stdout+b'\n--- STDERR ---\n'+p.stderr)
    if p.returncode:raise ValueError('original SPARC32 Kbuild failed: '+target)
    return {'argv':[a.replace(str(source),'<LINUX>').replace(str(out),'<OUT>') for a in argv],'exit_code':p.returncode,
            'stdout_sha256':fixed.digest(p.stdout),'stderr_sha256':fixed.digest(p.stderr)}
def checked(raw,source,tracked):
    config,auto,cmd=raw
    resolved=fixed.parse_dotconfig(config)
    if {k:v for k,v in resolved.items() if v is not None}!=fixed.parse_autoconf(auto):raise ValueError('auto.conf differs')
    if any(resolved.get(k)!='y' for k in ('CONFIG_SPARC','CONFIG_SPARC32','CONFIG_CPU_BIG_ENDIAN')) or resolved.get('CONFIG_64BIT')=='y' or resolved.get('CONFIG_SPARC64')=='y':
        raise ValueError('not real SPARC32 BE profile')
    lines=cmd.decode().splitlines()
    for k,v in (('ARCH','sparc'),('SRCARCH','sparc'),('CC','sparc64-linux-gnu-gcc'),('LD','sparc64-linux-gnu-ld')):
        if f'ifneq "$({k})" "{v}"' not in lines:raise ValueError('Kbuild target identity missing: '+k)
    dependencies=[]
    for path in cross.dependencies(cmd,'sparc64'):
        entry=tracked.get(path)
        if not entry or entry[0] not in ('100644','100755') or entry[1]!='blob':raise ValueError('dependency not pinned regular blob')
        fixed.verify_file(source,path,entry);dependencies.append({'path':path,'oid':entry[2]})
    return {'config_sha256':fixed.digest(config),'auto_conf_sha256':fixed.digest(auto),'dependency_cmd_sha256':fixed.digest(cmd),
            'dependencies_sha256':fixed.digest(fixed.json_bytes(dependencies)),'serialized_symbols':len(resolved),
            'active_assignments':sum(v is not None for v in resolved.values()),'parsed_include_files':len(dependencies)},dependencies

def run(source,out,tool_path,bison,python_path,lib_path):
    source=source.resolve(strict=True);out=out.resolve()
    if out.exists() or source==out or source in out.parents or out in source.parents:raise ValueError('fresh separate output required')
    tracked,before=fixed.verify_source(source)
    for path in (SEED,'arch/sparc/Makefile'):fixed.verify_file(source,path,tracked[path])
    out.mkdir();(out/'home').mkdir()
    env,host=fixed.build_env(tool_path,out/'home',bison,python_path)
    lib=Path(lib_path).resolve(strict=True)
    env['LD_LIBRARY_PATH']=str(lib)
    host['cross_library_sha256']=fixed.digest(fixed.json_bytes([[p.relative_to(lib).as_posix(),fixed.digest(p.read_bytes())] for p in sorted(lib.rglob('*')) if p.is_file()]))
    (out/'tool-probe').mkdir()
    tools=cross.cross_tools('sparc64',tool_path,env,out/'tool-probe')
    passes=[]; raws=[]
    for name in ('initial','cold'):
        d=out/name; logs=out/(name+'-logs');home=out/(name+'-home')
        for p in (d,logs,home): p.mkdir()
        e={**env,'HOME':str(home)}
        commands=[run_make(source,d,t,e,logs/(t+'.log')) for t in (TARGET,'syncconfig')]
        if b'--defconfig='+SEED.encode()+b' Kconfig' not in (logs/(TARGET+'.log')).read_bytes():raise ValueError('named defconfig not observed')
        raw=tuple((d/p).read_bytes() for p in ('.config','include/config/auto.conf','include/config/auto.conf.cmd'))
        summary,deps=checked(raw,source,tracked)
        (out/(name+'-dependencies.json')).write_bytes(fixed.json_bytes(deps))
        oracle=run_make(source,d,'testconfig',e,logs/'testconfig.log')
        log=(logs/'testconfig.log').read_text()
        if not re.search(r'collected 21 items\b',log) or not re.search(r'=+\s+21 passed\s+in [0-9.]+s\s+=+',log):raise ValueError('upstream test roster mismatch')
        # These v8 flags come from pinned arch/sparc/Makefile, not a guessed host profile.
        options=['-m32','-mcpu=v8','-mno-fpu','-Wa,-Av8','-ffreestanding','-fno-pic']
        probe=d/'probe';probe.mkdir()
        cc=['sparc64-linux-gnu-gcc',*options,'-x','c','-c','-','-o','probe.o']
        ld=['sparc64-linux-gnu-ld','-m','elf32_sparc','-r','-o','linked.o','probe.o']
        cross.probe_run(cc,e,probe,cross.PROBE_SOURCE)
        cross.probe_run(ld,e,probe)
        objects={p: (probe/p).read_bytes() for p in ('probe.o','linked.o')}
        if any(cross.elf_identity(b)!=(2,1,2,1) for b in objects.values()):raise ValueError('SPARC32 actual target ELF mismatch')
        passes.append({**summary,'commands':commands,'testconfig':oracle,'upstream_passed':21,'target_probe':{'compile_argv':cc,'link_argv':ld,'objects_sha256':{p:fixed.digest(b) for p,b in objects.items()}},'conf_sha256':fixed.digest((d/'scripts/kconfig/conf').read_bytes())})
        raws.append(raw)
    if raws[0]!=raws[1]:raise ValueError('cold raw output mismatch')
    controls={}
    for name,raw in {'wrong_arch':(raws[0][0],raws[0][1],raws[0][2].replace(b'ifneq "$(ARCH)" "sparc"',b'ifneq "$(ARCH)" "sparc64"')),'wrong_auto':(raws[0][0],raws[0][1].replace(b'CONFIG_SPARC32=y',b'CONFIG_SPARC32=n'),raws[0][2])}.items():
        try:checked(raw,source,tracked)
        except ValueError as exc:controls[name]=str(exc)
        else:raise ValueError('negative accepted: '+name)
    _,after=fixed.verify_source(source)
    if after['materialized_sha256']!=before['materialized_sha256']:raise ValueError('source changed')
    report={'schema':'heptakernel.linux-kconfig-explicit-sparc32.v1','linux_commit':fixed.COMMIT,'linux_root_tree':fixed.TREE,
            'source_config_blobs':{p:tracked[p][2] for p in (SEED,'arch/sparc/Makefile')},'source_materialized_sha256':before['materialized_sha256'],
            'host_tools':host,'cross_toolchain':tools,'passes':passes,'negative_controls':controls,'independent_raw_equal':True,
            'inventory_complete':False,'full_rewrite_complete':False,'scope':'named SPARC32 v8 target config only, no actual kernel build or runtime'}
    (out/'report.json').write_bytes(fixed.json_bytes(report))
if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--source',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
    p.add_argument('--tool-path',required=True);p.add_argument('--bison',required=True);p.add_argument('--python-path',required=True);p.add_argument('--lib-path',required=True)
    a=p.parse_args();run(a.source,a.out,a.tool_path,a.bison,a.python_path,a.lib_path)
