#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile/link the ordinary current-MM consumer without executing any output."""
from __future__ import annotations
import argparse, hashlib, json, os, shutil, subprocess, sys, time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
PIN={'views':'58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4',
     'disjoint':'f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'}
SOURCES=[('legacy-owner','views','src/disk_init_anon_ownership.hepta'),
         ('current-owner','views','src/disk_init_current_mm_ownership_v1.hepta'),
         ('current-planner','disjoint','src/disk_init_current_mm_usercopy_plan_v1.hepta')]
sha=lambda b:hashlib.sha256(b).hexdigest()

def identity(path):
    raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw),mode=path.stat().st_mode&0o777)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--toolchains',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    a.output.mkdir(parents=True,exist_ok=False)
    commands=[];objects=[];identities={}
    nm=Path(shutil.which('nm')).resolve();ld=Path(shutil.which('ld')).resolve()
    allowed={str(nm),str(ld)}
    for profile in PIN:
        compiler=(a.toolchains/'profiles'/profile/'compiler-rebuilt-2').resolve()
        i=identity(compiler);assert i['sha256']==PIN[profile]
        identities[profile]=i;allowed.add(str(compiler))
    report=dict(schema='heptakernel.current-mm-static-compile.v1',status='STATIC_BUILD_RUNNING',
        compiler_identities=identities,host_tools={'nm':identity(nm),'ld':identity(ld)},
        compiler_invocations=0,subject_executions=0,guest_executions=0,qualification='HOLD',commands=commands)
    def save():
        (a.output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    def run(label,argv,raw=None):
        assert argv[0] in allowed
        if argv[0]==str(nm):assert argv[1] in ('-u','-a')
        if argv[0]==str(ld):assert argv[1]=='-r'
        started=time.time_ns()
        r=subprocess.run(argv,input=raw,cwd=a.output,env={'PATH':''},capture_output=True,timeout=300)
        (a.output/(label+'.stdout')).write_bytes(r.stdout);(a.output/(label+'.stderr')).write_bytes(r.stderr)
        commands.append(dict(label=label,argv=argv,exit_code=r.returncode,elapsed_ns=time.time_ns()-started,
            stdin_sha256=None if raw is None else sha(raw),stdout_sha256=sha(r.stdout),stdout_bytes=len(r.stdout),
            stderr_sha256=sha(r.stderr),stderr_bytes=len(r.stderr)))
        save();return r
    try:
        for label,profile,name in SOURCES:
            raw=(ROOT/name).read_bytes();(a.output/(label+'.hepta')).write_bytes(raw)
            compiler=identities[profile]['path'];r=run(label,[compiler],raw)
            report['compiler_invocations']+=1;save()
            assert r.returncode==0 and not r.stderr and r.stdout[:4]==b'\x7fELF',label
            obj=a.output/(label+'.o');obj.write_bytes(r.stdout);os.chmod(obj,0o644);objects.append(obj)
            assert int.from_bytes(r.stdout[16:18],'little')==1,'expected relocatable ELF'
            n=run(label+'-symbols',[str(nm),'-a',str(obj)])
            assert n.returncode==0
        linked=a.output/'current-mm-consumer.o'
        r=run('link',[str(ld),'-r','-o',str(linked),*(str(o) for o in objects)])
        assert r.returncode==0
        r=run('unresolved',[str(nm),'-u',str(linked)])
        assert r.returncode==0 and not r.stdout and not r.stderr
        r=run('linked-symbols',[str(nm),'-a',str(linked)]);assert r.returncode==0
        symbols=r.stdout.decode()
        for name in ('native_disk_init_anon_ownership','native_disk_init_current_mm_ownership_v1',
                     'native_disk_init_current_mm_usercopy_plan_v1'):
            assert sum(line.endswith(' '+name) for line in symbols.splitlines())==1,name
        for profile in PIN:assert identity(Path(identities[profile]['path']))==identities[profile]
        report.update(status='STATIC_COMPILE_LINK_PASS',linked_object=identity(linked),
            object_identities=[identity(p) for p in objects],unresolved_symbols=0)
    except BaseException as error:
        report.update(status='STATIC_COMPILE_LINK_FAIL',error=type(error).__name__+': '+str(error));save();raise
    save();print(json.dumps({k:v for k,v in report.items() if k not in ('commands','compiler_identities','host_tools')},sort_keys=True))

if __name__=='__main__':main()
