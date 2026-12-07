#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the qualified raw native SYSCALL terminal to real canonical VFS guests."""
from __future__ import annotations
import argparse
import contextlib
import importlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'));sys.path.insert(0,str(ROOT))
from build_guest_open import compile_object,run,sha,symbols,text_section
from native_guest_entry import FLAGS as ENTRY_FLAGS
from test_guest_fcntl import verify_trace
from test_guest_native_syscall_setup import msr_snapshot
from test_x86_vfs_syscall_frame import RAW,SAVED,U64
from tools.bootstrap_hia_kernel import validate_compiler as validate_kernel
from tools.bootstrap_hia_syscall_capture import validate_compiler as validate_capture
from test_x86_syscall_capture import tools_identity

PREFIXES=('guest-open','guest-open-pio','guest-open-seek','guest-open-truncate','guest-open-replace','guest-open-otrunc')
POSITIVE={
 'guest-open':b'HIA CPL3 OPEN SHARED INODES INDEPENDENT OFDS PASS',
 'guest-open-pio':b'HIA CPL3 OPEN POSITIONAL SHARED INODES PRESERVED CURSORS PASS',
 'guest-open-seek':b'HIA CPL3 OPEN LSEEK SHARED OFD CURSORS PASS',
 'guest-open-truncate':b'HIA CPL3 OPEN FTRUNCATE SHARED INODE CURSORS PASS',
 'guest-open-replace':b'HIA CPL3 OPEN DUP2 DUP3 OFD LIFETIME PASS',
 'guest-open-otrunc':b'HIA CPL3 OPEN O_TRUNC INODE ALLOCATION ORDER PASS',
}
SEEDS=dict(rbx=0x1011121314151617,rbp=0x2021222324252627,r8=0x3031323334353637,r9=0x4041424344454647,
 r12=0x6061626364656667,r13=0x7071727374757677,r14=0x18191a1b1c1d1e1f,r15=0x28292a2b2c2d2e2f)
HIGH=0xffff800000000000
INPUTS=(
 'src/x86_native_syscall_dispatch.hepta','src/x86_vfs_syscall_frame.hepta','src/x86_vfs_syscall_gs.hepta',
 'arch/x86_64/vfs_guest_native_capture.inc.S','arch/x86_64/native_syscall_setup.inc',
 'tests/test_guest_native_syscall_capture.py','tests/test_x86_vfs_syscall_frame.py',
 'tests/test_x86_syscall_capture.py','tests/test_guest_native_syscall_setup.py',
 'tools/bootstrap_hia_syscall_capture.py','tools/hia_syscall_capture_overlay.py',
 'compatibility/hia-syscall-capture-toolchain-lock.json','tools/vfs_native_syscall_capture.mk',
)

def module(prefix,kind):return importlib.import_module(kind+'_'+prefix.replace('-','_'))

def flags(prefix,case,builder,native=True):
    result=['HEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP','HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN',*ENTRY_FLAGS]
    for inherited in PREFIXES[1:PREFIXES.index(prefix)+1]:
        result.append('HEPTAKERNEL_TEST_SYSCALL_'+inherited.replace('-','_').upper())
    if native:result.append('HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE')
    if case in builder.BRIDGE_CONTROLS:result.append(builder.BRIDGE_CONTROLS[case])
    if case=='bad-descriptor':result.append('HEPTAKERNEL_TEST_GOPEN_CAPTURE_BAD_DESCRIPTOR')
    return ['-D'+name+'=1' for name in result]

def parse(raw):
    at=0;records=[];sizes={'G':24,'A':160,'H':56,'B':128,'R':160,'D':40}
    while at<len(raw):
        assert at+9<=len(raw)
        kind=chr(raw[at]);length=struct.unpack_from('<Q',raw,at+1)[0]
        assert kind in sizes and length==sizes[kind] and at+9+length<=len(raw)
        records.append((kind,raw[at+9:at+9+length]));at+=9+length
    return records

def records(raw,table,scenario,case,prefix,mutant=None):
    rows=parse(raw);assert rows and rows[0][0]=='G'
    setup=struct.unpack('<3Q',rows[0][1])
    if case=='bad-descriptor':
        assert setup==(6,0,0) and len(rows)==1
        return dict(setup=setup,captures=0,returns=0,frames=[])
    assert setup==(0,0,table['gopen_capture_descriptor'])
    at=1;entries=[]
    while at<len(rows):
        assert rows[at][0]=='A' and rows[at+1][0]=='H'
        captured=rows[at][1];context=struct.unpack('<7Q',rows[at+1][1]);sequence=len(entries)
        supplied=scenario.abi(scenario.SCENARIO[sequence])
        if len(supplied)==5:nr,arg1,arg2,arg3,wanted=supplied;arg4=0x5051525354555657
        else:nr,arg1,arg2,arg3,arg4,wanted=supplied
        rip=0x400000+table['gopen_return_'+str(sequence)]-table['gopen_user_start']
        expected=dict(SEEDS,rax=nr,rdi=arg1,rsi=arg2,rdx=arg3,r10=arg4,rcx=rip,r11=0x202,
                      rip=rip,cs=0x43,flags=0x202,rsp=0x602000,ss=0x3b)
        want=struct.pack('<20Q',*(expected[name]&U64 for name in RAW))
        assert captured==want,(prefix,case,sequence,'raw capture',struct.unpack('<20Q',captured),expected)
        phase,address,sp,live,gs,kgs,top=context
        assert (phase,address,sp,gs,kgs,top)==(sequence+1,table['stack_top']-160,table['stack_top']-224,
            table['gopen_capture_descriptor'],0,table['stack_top']) and live&0x600==0,context
        at+=2
        assert at<len(rows) and rows[at][0]=='B'
        adapted=rows[at][1];named={name:expected[name] for name in SAVED}
        if mutant=='wrong-rdi':named['rdi']=expected['rsi']
        assert adapted==struct.pack('<16Q',*(named[name]&U64 for name in SAVED))
        at+=1;entry=dict(sequence=sequence,syscall=nr,raw_sha256=sha(captured),saved_sha256=sha(adapted),context=context,return_sha256=None)
        if at<len(rows) and rows[at][0]=='R':
            returned=rows[at][1];actual=dict(zip(RAW,struct.unpack('<20Q',returned)));expected_return=dict(expected)
            if mutant=='wrong-result-field':
                expected_return['rbx']=wanted;expected_return['rax']=nr
            elif case=='ok':expected_return['rax']=wanted
            else:expected_return['rax']=actual['rax']
            if case=='corrupt-r10':expected_return['r10']^=1
            assert returned==struct.pack('<20Q',*(expected_return[name]&U64 for name in RAW)),(prefix,case,sequence,'return')
            if case!='ok' and mutant is None and sequence+1<len(scenario.SCENARIO):
                # All earlier returns obey the independent unchanged scenario;
                # the last may be the deliberately incorrect result under test.
                if at+1<len(rows):assert actual['rax']==wanted&U64,(prefix,case,sequence,actual['rax'],wanted)
            entry.update(return_sha256=sha(returned),result=actual['rax'] if actual['rax']<1<<63 else actual['rax']-(1<<64),expected_result=wanted)
            at+=1
        else:
            assert prefix=='guest-open-seek' and case=='accept-overflow' and at==len(rows)
        entries.append(entry)
    return dict(setup=setup,captures=len(entries),returns=sum(x['return_sha256'] is not None for x in entries),frames=entries)

def boot_checks(path):
    text=subprocess.check_output(['objdump','-d',path],text=True)
    counts={name:len(re.findall(r'\b'+name+r'\s*$',text,re.M)) for name in ('swapgs','iretq','sysretq','wrmsr')}
    assert counts==dict(swapgs=0,iretq=0,sysretq=0,wrmsr=1),counts
    assert '<gopen_entry>:' not in text and '<gopen_capture_callback>:' in text
    return counts

def build(out,prefix,case,builder,base,extra,mutant=None):
    objects=dict(base['objects']);objects.update(extra)
    if mutant is not None:objects[mutant[0]]=mutant[1]
    stem=prefix+'-'+case;boot=out/(stem+'-boot.o');elf=out/(stem+'.elf');image=out/(stem+'-multiboot.elf')
    run('cc',*flags(prefix,case,builder),'-c','-m64','-nostdlib','-fno-pie','-o',boot,'arch/x86_64/boot.S')
    counts=boot_checks(boot)
    run('ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T','arch/x86_64/linker.ld','-o',elf,boot,*[x['object'] for x in objects.values()])
    assert not subprocess.check_output(['nm','-u',elf]).strip()
    run('objcopy','-O','elf32-i386',elf,image)
    table=symbols(elf);binding=builder.verify_linked(elf,image,objects)
    spans=[(table[name],table[name]+length,name) for name,length in (('gopen_capture_descriptor',16),('gopen_capture_frame',8),('gopen_capture_request',16),('gopen_capture_context',56),('gopen_saved',128),('stack_bottom',262144))]
    spans.sort();assert all(0x100000<=start<end<=0x400000 for start,end,_ in spans)
    assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]));assert table['gopen_capture_descriptor']%16==0
    offset=table['native_vfs_syscall_dispatch']-text_section(elf)[0]
    assert text_section(elf)[1][offset:offset+3]==bytes.fromhex('0f01f8')
    return dict(elf=str(elf),image=str(image),elf_sha256=sha(elf.read_bytes()),image_sha256=sha(image.read_bytes()),objects=objects,binding=binding,owned_spans=spans,assembly_privilege_sites=counts)

def observe(qemu,out,prefix,case,record,builder,tester,scenario,board,mutant=None):
    image=Path(record['image']);elf=Path(record['elf']);table=symbols(elf)
    stem=prefix+'-'+case+'-'+board;trace=out/(stem+'.trace');frames=out/(stem+'.frames');log=out/(stem+'.log')
    command=[qemu,'-accel','tcg','-machine',board,'-cpu','max','-m','128M','-display','none','-monitor','none','-serial','stdio','-no-reboot',
      '-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',str(image),'-d','int','-D',str(trace),'-debugcon','file:'+str(frames),'-global','isa-debugcon.iobase=0xe9']
    result=subprocess.run(command,capture_output=True,timeout=20)
    log.write_bytes(result.stdout);(out/(stem+'.stderr')).write_bytes(result.stderr)
    (out/(stem+'.process.json')).write_text(json.dumps(dict(command=command,returncode=result.returncode),indent=2)+'\n')
    assert not result.stderr,(case,result.stderr)
    evidence=records(frames.read_bytes(),table,scenario,case,prefix,mutant)
    lines=result.stdout.splitlines();marker=POSITIVE[prefix] if case=='ok' else (b'HIA GUEST OPEN STATE MISMATCH' if case in getattr(tester,'KERNEL_REFUSALS',set()) or case=='bad-descriptor' else b'HIA GUEST OPEN USER MISMATCH')
    markers=[line for line in lines if line.startswith((b'HIA CPL3 OPEN ',b'HIA GUEST OPEN ')) and line not in (b'HIA GUEST OPEN FRAME ADMITTED',b'HIA GUEST OPEN REFUSED UNCHANGED')]
    expected_exit=45 if case=='ok' else 35
    assert result.returncode==expected_exit and markers==[marker],(prefix,case,board,result.returncode,markers,result.stdout[-1000:])
    count=0 if case=='bad-descriptor' else (1 if mutant else tester.FRAMES[case])
    assert evidence['captures']==count and lines.count(b'HIA GUEST OPEN FRAME ADMITTED')==count
    expected_returns=count-int(prefix=='guest-open-seek' and case=='accept-overflow')
    assert evidence['returns']==expected_returns
    if case!='bad-descriptor':
        assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY')==1
        if mutant:prior=0
        elif case=='ok' or (case in getattr(tester,'KERNEL_REFUSALS',set()) and prefix!='guest-open-seek'):prior=len(scenario.SCENARIO)
        else:prior=tester.FRAMES[case]-1
        refusals=(int(mutant=='wrong-rdi') if mutant else
          sum(scenario.abi(row)[-1]<0 for row in scenario.SCENARIO[:prior])+int(case in tester.LATE_REFUSALS))
        assert lines.count(b'HIA GUEST OPEN REFUSED UNCHANGED')==refusals,(prefix,case,board,refusals)
        if prefix=='guest-open-seek' and case=='accept-overflow':events=[]
        else:
            use_ok=case=='ok' or case in getattr(tester,'KERNEL_REFUSALS',set())
            events=verify_trace(trace,record['binding']['user_ok_rip' if use_ok else 'user_bad_rip'])
    else:events=[];refusals=0
    msrs=msr_snapshot({'expected_lstar':table['native_vfs_syscall_dispatch']+HIGH},result.stdout.decode())
    assert record['image_sha256']==sha(image.read_bytes()) and record['elf_sha256']==sha(elf.read_bytes())
    builder.verify_linked(elf,image,record['objects'])
    return dict(prefix=prefix,case=case,board=board,status='PASS',command=command,exit_code=result.returncode,admitted=count,returns=expected_returns,refusals=refusals,
      raw_sha256=sha(frames.read_bytes()),log_sha256=sha(result.stdout),trace_sha256=sha(trace.read_bytes()),evidence=evidence,cpl3_events=events,msrs=msrs)

def legacy_equivalence(out,prefix,builder):
    historical=out/'legacy-source';historical.mkdir(exist_ok=True)
    for name in subprocess.check_output(['git','ls-files','arch/x86_64'],text=True).splitlines():
        if Path(name).suffix not in ('.S','.inc','.ld'):continue
        target=historical/name;target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(subprocess.check_output(['git','show','HEAD:'+name]))
    def expanded(path):
        data=subprocess.check_output(['cc',*flags(prefix,'ok',builder,False),'-E','-P',str(path)])
        return b'\n'.join(line.strip() for line in data.splitlines() if line.strip())
    # The standalone file include paths used by the six existing profiles are
    # relative; source-only comparison happens before assembly or linking.
    before=expanded(historical/'arch/x86_64/boot.S');after=expanded(ROOT/'arch/x86_64/boot.S')
    assert before==after,prefix
    return dict(profile=prefix,identical_preprocessed_legacy_source_sha256=sha(after),base_commit=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip())

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--compiler',type=Path,required=True);ap.add_argument('--kernel-compiler-dir',type=Path,required=True)
    ap.add_argument('--capture-compiler-dir',type=Path,required=True);ap.add_argument('--qemu',required=True);ap.add_argument('--qemu-binary',type=Path);ap.add_argument('--output',type=Path,required=True)
    args=ap.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    core=args.compiler.resolve();kernel=args.kernel_compiler_dir.resolve();capture=args.capture_compiler_dir.resolve()
    identity=dict(kernel=validate_kernel(kernel),capture=validate_capture(capture));executables=tools_identity(args.qemu,args.qemu_binary)
    inputs={name:sha((ROOT/name).read_bytes()) for name in INPUTS}
    report=dict(schema='heptakernel.vfs-native-syscall-capture.v1',status='FAIL',toolchains=identity,execution_tools=executables,inputs=inputs,
      all_target_code_hia=False,full_linux_acceptance='HOLD',profiles={},observations=[],legacy_equivalence=[],controls=[])
    try:
        extra={}
        for alias,path,compiler in (('native_vfs_syscall_dispatch','src/x86_native_syscall_dispatch.hepta',capture/'compiler-rebuilt-2'),('native_vfs_syscall_gs','src/x86_vfs_syscall_gs.hepta',kernel/'compiler-rebuilt-2'),('native_vfs_syscall_frame','src/x86_vfs_syscall_frame.hepta',core)):
            obj,meta=compile_object(str(compiler),alias,(ROOT/path).read_bytes(),'f0',alias,'native-vfs-capture')
            meta.update(source=path,compiler_sha256=sha(compiler.read_bytes()));extra[alias]=meta
        assert extra['native_vfs_syscall_dispatch']['native_text_sha256']==json.loads((ROOT/'compatibility/hia-syscall-capture-toolchain-lock.json').read_text())['terminal_text_sha256']
        for prefix in PREFIXES:
            directory=out/prefix;directory.mkdir();builder=module(prefix,'build');tester=module(prefix,'test');scenario=importlib.import_module(prefix.replace('-','_')+'_scenario')
            with (directory/'baseline-build.stdout').open('w') as stdout,contextlib.redirect_stdout(stdout):builder.main(str(core),native_entry_compiler_dir=kernel)
            manifest=json.loads(Path('build',prefix+'-build-report.json').read_text())
            for name,digest in manifest['inputs'].items():
                assert sha((ROOT/name).read_bytes())==digest;assert name not in inputs or inputs[name]==digest;inputs[name]=digest
            for base in manifest['cases'].values():
                for obj in base['objects'].values():
                    name=obj['source'];digest=obj['source_sha256'];assert sha((ROOT/name).read_bytes())==digest;inputs[name]=digest
            report['legacy_equivalence'].append(legacy_equivalence(out,prefix,builder))
            linux=tester.linux_reference(directory/'linux-reference.json')
            builds={};total=0
            for case in builder.CASES:
                record=build(directory,prefix,case,builder,manifest['cases'][case],extra);builds[case]=record
                for board in ('pc','q35'):
                    observation=observe(args.qemu,directory,prefix,case,record,builder,tester,scenario,board)
                    report['observations'].append(observation);total+=observation['admitted']
            report['profiles'][prefix]=dict(builds=builds,linux=linux,native_calls=total)
            print(prefix+': '+str(len(builder.CASES)*2)+' real guests passed; '+str(total)+' native captures',flush=True)
        prefix='guest-open';builder=module(prefix,'build');tester=module(prefix,'test');scenario=importlib.import_module('guest_open_scenario')
        directory=out/'composition-controls';directory.mkdir();base=report['profiles'][prefix]['builds']['ok'];variants={}
        source=(ROOT/'src/x86_vfs_syscall_frame.hepta').read_bytes()
        for name,old,new in (
          ('wrong-rdi',b'capture__source_3:usize = const() {"value":72}',b'capture__source_3:usize = const() {"value":80}'),
          ('wrong-result-field',b'result__target:usize = const() {"value":112}',b'result__target:usize = const() {"value":104}')):
            assert source.count(old)==1;changed=source.replace(old,new);path=directory/(name+'.hepta');path.write_bytes(changed)
            obj,meta=compile_object(str(core),name,changed,'f0','native_vfs_syscall_frame','native-vfs-control')
            meta['source']=str(path);variants[name]=('native_vfs_syscall_frame',meta)
        for case in ('bad-descriptor',*variants):
            record=build(directory,prefix,case,builder,base,extra,variants.get(case));runs=[]
            for board in ('pc','q35'):runs.append(observe(args.qemu,directory,prefix,case,record,builder,tester,scenario,board,case if case in variants else None))
            report['controls'].append(dict(case=case,build=record,runs=runs,status='DETECTED'))
        for name,digest in inputs.items():assert sha((ROOT/name).read_bytes())==digest,name
        assert identity==dict(kernel=validate_kernel(kernel),capture=validate_capture(capture)) and executables==tools_identity(args.qemu,args.qemu_binary)
        report.update(status='PASS',guest_runs=len(report['observations'])+sum(len(c['runs']) for c in report['controls']),native_captures=sum(r['admitted'] for r in report['observations']),native_returns=sum(r['returns'] for r in report['observations']),all_inputs_reread=True)
    finally:
        report['inputs']=inputs;(out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({key:report[key] for key in ('status','guest_runs','native_captures','native_returns')}),flush=True)
if __name__=='__main__':main()
