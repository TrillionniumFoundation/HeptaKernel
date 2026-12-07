#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent raw-SYSCALL capture plus real file exec and selected-frame return."""
from __future__ import annotations
import argparse
import copy
import importlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'));sys.path.insert(0,str(ROOT))
import build_guest_file_exec as single_build
import build_guest_file_reexec as repeat_build
import guest_file_exec_scenario as initial
import guest_file_reexec_scenario as repeat
import vfs_fcntl_exec_scenario as setter_scenario
import test_guest_native_vfs_fcntl_exec as setter_exec
import test_guest_native_syscall_capture as raw_capture
import test_guest_file_exec_native_return as old_single
import test_guest_file_reexec_native_return as old_repeat
import test_guest_file_reexec as repeat_test
from test_guest_native_vfs_return import trace_events
from test_x86_vfs_exec_return_frame import model as constructor_model,binding as constructor_binding
from test_x86_vfs_syscall_frame import RAW,SAVED,U64
from build_guest_open import compile_object,run,sha,symbols,text_section
SOURCE='src/x86_vfs_exec_return_frame.hepta'
FLAG='HEPTAKERNEL_NATIVE_VFS_FILE_EXEC_CAPTURE'
FIXTURE='tests/fixtures/vfs_native_file_exec_capture.inc.S'
SNAPSHOT='tests/fixtures/vfs_native_exec_entry_snapshot.inc.S'
SIZES={'G':24,'A':160,'H':56,'U':176,'B':128,'X':9024,'P':9024,'M':12288,'T':56,
       'L':112,'S':112,'O':160,'C':16,'V':128,'R':160,'K':32,'Z':9024,'D':40}


def frozen():
    names=set(setter_exec.frozen())
    names.update((SOURCE,FIXTURE,SNAPSHOT,'tools/native_raw_file_exec.mk','src/x86_vfs_lifecycle_syscalls.hepta',
        'tests/test_x86_vfs_exec_return_frame.py','tests/test_guest_native_raw_file_exec.py',
        'tests/guest_file_reexec_parent.S','tests/guest_file_reexec_child.S','tests/guest_file_reexec_common.inc.S'))
    for m in tuple(sys.modules.values()):
        p=getattr(m,'__file__',None)
        if p and Path(p).is_file() and Path(p).resolve().is_relative_to(ROOT):names.add(str(Path(p).resolve().relative_to(ROOT)))
    return {n:sha((ROOT/n).read_bytes())for n in sorted(names)}


def derive(out):
    records=[]
    def change(name,a,b):
        path=ROOT/name;before=path.read_bytes();assert before.count(a)==1,name
        after=before.replace(a,b);path.write_bytes(after)
        old=out/'original'/name;new=out/'derived'/name
        old.parent.mkdir(parents=True,exist_ok=True);new.parent.mkdir(parents=True,exist_ok=True)
        old.write_bytes(before);new.write_bytes(after)
        records.append(dict(path=name,before_sha256=sha(before),after_sha256=sha(after),old=a.decode(),new=b.decode(),original=str(old),derived=str(new)))
    change('arch/x86_64/vfs_guest_open.inc.S',b'#include "vfs_guest_native_capture.inc.S"',b'#include "../../tests/fixtures/vfs_native_file_exec_capture.inc.S"')
    change('arch/x86_64/vfs_guest_file_exec.inc.S',b'gexec_observe:\n',b'''gexec_observe:
    /* Independent complete final canonical image, never an execution input. */
    movb $'O', %al
    movq gopen_capture_frame(%rip), %rdi
    movl $160, %esi
    call gopen_capture_emit
    movb $'Z', %al
    leaq gopen_state(%rip), %rdi
    movl $9024, %esi
    call gopen_capture_emit
''')
    for name in ('tests/guest_file_exec_program.S','tests/guest_file_reexec_parent.S','tests/guest_file_reexec_child.S'):
        change(name,b'_start:\n',b'''#include "fixtures/vfs_native_exec_entry_snapshot.inc.S"
_start:
    native_exec_entry_snapshot
.global native_exec_after_snapshot
native_exec_after_snapshot:
''')
    # The parent ELF embeds the child ELF. Keep the original 3840-byte payload
    # admission by using shorter equal-value argument instructions. All actual
    # new-program RSI/RDX values are explicitly checked below to fit uint32;
    # the original syscall helper establishes flags after these instructions.
    change('tests/guest_file_reexec_common.inc.S',
        b'    movq $\\b, %rsi\n    movq $\\c, %rdx\n    movq $\\fourth, %r10\n',
        b'''    movl $\\b, %esi
    movl $\\c, %edx
    .if \\fourth == 0
    xorl %r10d, %r10d
    .else
    movq $\\fourth, %r10
    .endif
''')
    return records


def guard_refusal(out):
    cmd=['cc','-x','assembler-with-cpp','-E','-P','-DHEPTAKERNEL_NATIVE_SYSCALL_SETUP=1','-DHEPTAKERNEL_NATIVE_IRET_USER=1',
         '-DHEPTAKERNEL_NATIVE_SYSCALL_CAPTURE=1','-DHEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC=1','arch/x86_64/vfs_guest_native_capture.inc.S']
    p=subprocess.run(cmd,capture_output=True)
    (out/'original-guard.stdout').write_bytes(p.stdout);(out/'original-guard.stderr').write_bytes(p.stderr)
    assert p.returncode!=0 and b'Raw capture owns its return; exec context replacement is a separate contract'in p.stderr
    return dict(command=cmd,returncode=p.returncode,guard_source_sha256=sha((ROOT/'arch/x86_64/vfs_guest_native_capture.inc.S').read_bytes()),stderr_sha256=sha(p.stderr))


def compile_base(args):
    records,config=setter_exec.compile_base(args)
    for name in ('gopen_dup_f0','gopen_close_f0'):assert name in records;del records[name]
    for alias,src,compiler in (
      ('native_vfs_syscall_dispatch','src/x86_native_syscall_dispatch.hepta',args.capture_compiler_dir/'compiler-rebuilt-2'),
      ('native_vfs_syscall_gs','src/x86_vfs_syscall_gs.hepta',args.kernel_compiler_dir/'compiler-rebuilt-2'),
      ('native_vfs_syscall_frame','src/x86_vfs_syscall_frame.hepta',args.compiler),
      ('native_vfs_exec_return_frame',SOURCE,args.compiler),
      ('native_vfs_lifecycle_syscalls','src/x86_vfs_lifecycle_syscalls.hepta',args.compiler)):
        _,meta=compile_object(str(compiler),alias,(ROOT/src).read_bytes(),'f0',alias,'raw-file-exec')
        meta.update(source=src,compiler_sha256=sha(compiler.read_bytes()));records[alias]=meta
    assert records['native_vfs_syscall_dispatch']['native_text_sha256']==json.loads((ROOT/'compatibility/hia-syscall-capture-toolchain-lock.json').read_text())['terminal_text_sha256']
    return records,config


def prepare_case(profile,case):
    if profile=='single':
        payload,table,sites=single_build.program();before=single_build.prefix
        try:single_build.prefix=setter_scenario.prefix;rows,total=single_build.make_calls(payload,table,sites,refusal=case in single_build.REFUSALS)
        finally:single_build.prefix=before
        payloads={'parent':payload};tables={'parent':table};sequence=rows+initial.suffix();refusal=0
        state=setter_scenario.expected_state(payload)
    else:
        refusal=repeat_build.REFUSALS[case][0]if case in repeat_build.REFUSALS else 0
        payloads,tables=repeat_build.programs(refusal,True);payload=payloads['parent']
        state,sequence=repeat.expected_state(payload,payloads['child'],refusal)
        stages=[('parent',len(repeat.parent_first(payloads['child'],refusal==2))),('child',len(repeat.child_calls(refusal==3))),('parent',len(repeat.parent_final()))]
        returns=[tables[stage]['rex_syscall_return']for stage,count in stages for _ in range(count)]
        table={'exec_bad':tables['parent']['rex_bad'],'exec_old_code_probe':tables['parent']['rex_bad'],**{f'exec_return_{i}':a for i,a in enumerate(returns)}}
        sites=[(i,a-2)for i,a in enumerate(returns)]
        rows,total=single_build.make_calls(payload,table,sites)
        assert all(0<=r[3]<=0xffffffff and 0<=r[4]<=0xffffffff for r in sequence[len(rows):])
    assert total==len(sequence)
    Path('build/guest-file-exec-program.bin').write_bytes(payload)
    Path('build/guest-file-exec-initial-state.bin').write_bytes(initial.encode(initial.Model()))
    Path('build/guest-file-exec-expected-state.bin').write_bytes(state)
    return dict(profile=profile,case=case,payloads=payloads,tables=tables,sites=sites,old_calls=len(rows),calls=total,rows=sequence,refusal_generation=refusal,expected_state=state)


def link(out,prepared,base,config,mutant=None):
    profile,case=prepared['profile'],prepared['case'];stem=profile+'-'+case
    records={n:dict(v)for n,v in base.items()}
    if mutant:records['native_vfs_exec_return_frame']=mutant
    for meta in records.values():meta['object']=str(Path(meta['object']).resolve())
    flags=['HEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP','HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN','HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO',
        'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK','HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_TRUNCATE','HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC',
        'HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE','HEPTAKERNEL_NATIVE_VFS_SCALAR_SYSCALLS','HEPTAKERNEL_NATIVE_VFS_LIFECYCLE_SYSCALLS',FLAG,*config['flags']]
    if profile=='repeat':flags.append('HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_REEXEC')
    if profile=='single'and case in single_build.REFUSALS:flags.append(single_build.REFUSALS[case])
    if profile=='repeat'and case in repeat_build.REFUSALS:
        generation,flag=repeat_build.REFUSALS[case];flags.extend((flag,'HEPTAKERNEL_REEXEC_REFUSE_GENERATION='+str(generation)))
    boot=out/(stem+'-boot.o');elf=out/(stem+'.elf');image=out/(stem+'-multiboot.elf')
    definitions=['-D'+flag if'='in flag else'-D'+flag+'=1'for flag in flags]
    run('cc',*definitions,'-c','-m64','-nostdlib','-fno-pie','-o',boot,'arch/x86_64/boot.S')
    privileged=raw_capture.boot_checks(boot)
    disassembly=subprocess.check_output(['objdump','-dr',boot],text=True)
    assert all(name not in disassembly for name in('gopen_entry','gopen_dup_f0','gopen_close_f0','gopen_flags_f0','native_restore_user_frame'))
    assert disassembly.count('native_vfs_exec_return_frame')==1
    run('ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T','arch/x86_64/linker.ld','-o',elf,boot,*[m['object']for m in records.values()])
    assert not subprocess.check_output(['nm','-u',elf]).strip();run('objcopy','-O','elf32-i386',elf,image)
    if profile=='single':bound=single_build.verify_linked(elf,image,records,prepared['payloads']['parent'],prepared['sites'],prepared['old_calls'])
    else:bound=repeat_build.verify_linked(elf,image,records,prepared['payloads'],prepared['tables'],prepared['old_calls'])
    table=symbols(elf)
    spans=sorted((table[n],table[n]+size,n)for n,size in(
        ('gopen_capture_descriptor',16),('gopen_capture_frame',8),('gopen_capture_request',16),('gopen_capture_context',56),
        ('gopen_saved',128),('gopen_exec_return_request',16),('gopen_exec_selected_frame',160),('gopen_exec_return_context',32),
        ('gopen_native_exec_context',56),('gopen_state',9024),('gopen_scalar_record',112),('gopen_lifecycle_record',112),
        ('gexec_tx',13456),('gexec_reply',9024),('gexec_tables_a',12288),('gexec_tables_b',12288),('stack_bottom',262144)))
    assert all(0x100000<=a<b<=0x400000 for a,b,_ in spans)
    assert all(a[1]<=b[0]for a,b in zip(spans,spans[1:]));assert table['gopen_exec_selected_frame']%16==0
    fixtures={}
    for name in('constants.inc.S','user-calls.inc.S','return-sites.inc.S','initial-state.bin','expected-state.bin','program.bin'):
        data=Path('build/guest-file-exec-'+name).read_bytes();p=out/(stem+'-'+name);p.write_bytes(data);fixtures[str(p)]=sha(data)
    for stage,payload in prepared['payloads'].items():
        p=out/(stem+'-'+stage+'.bin');p.write_bytes(payload);fixtures[str(p)]=sha(payload)
    return dict(profile=profile,case=case,elf=str(elf),image=str(image),elf_sha256=sha(elf.read_bytes()),image_sha256=sha(image.read_bytes()),
        objects=records,binding=bound,owned_spans=spans,assembly_privilege_sites=privileged,fixtures=fixtures,
        old_program_syscalls=prepared['old_calls'],calls=prepared['calls'],tables=prepared['tables'],refusal_generation=prepared['refusal_generation'],
        full_register_user_checks=True,raw_terminal_unchanged=True,original_guard_unchanged=True)


def parse(data):
    at=0;rows=[]
    while at<len(data):
        assert at+9<=len(data);kind=chr(data[at]);n=struct.unpack_from('<Q',data,at+1)[0]
        assert kind in SIZES and n==SIZES[kind]and at+9+n<=len(data),(kind,n,at)
        rows.append((kind,data[at+9:at+9+n]));at+=9+n
    return rows


def check_records(raw,record,prepared,control=None):
    rows=parse(raw);table=symbols(record['elf']);profile=record['profile'];case=record['case'];sequence=prepared['rows']
    assert rows[0]==('G',struct.pack('<3Q',0,0,table['gopen_capture_descriptor']))
    at=1;calls=[];publications=[];scalar=[];lifecycles=[];model=initial.Model();generation=1;last_start=None;user_witnesses=0;final=None
    entry_witnesses=[];witnessed_generations=set()
    sites=old_repeat.continuation_sites(record)if profile=='repeat'else None
    while at<len(rows):
        index=len(calls);item=sequence[index];kind,nr,a,b,c,d,wanted,_=item
        assert [x[0]for x in rows[at:at+2]]==['A','H']
        original=rows[at][1];context=struct.unpack('<7Q',rows[at+1][1]);at+=2
        if index<record['old_program_syscalls']:rip=0x400000+table['gopen_return_'+str(index)]-table['gopen_user_start']
        elif profile=='single':rip=record['tables']['parent']['exec_return_'+str(index-record['old_program_syscalls'])]
        else:rip=record['tables'][sites[index-record['old_program_syscalls']][0]]['rex_syscall_return']
        regs=dict(raw_capture.SEEDS,rax=nr,rdi=a,rsi=b,rdx=c,r10=d,rcx=rip,r11=0x202,rip=rip,flags=0x202,rsp=0x602000,cs=0x43,ss=0x3b)
        if profile=='repeat'and index>=record['old_program_syscalls']:
            _,continuation,final_stage=sites[index-record['old_program_syscalls']];regs.update(rbx=0x601fc0,r12=wanted&U64,r13=final_stage,r15=continuation)
        expected_raw=struct.pack('<20Q',*(regs[n]&U64 for n in RAW));assert original==expected_raw,(profile,case,index,'capture')
        assert context[:3]==(index+1,table['stack_top']-160,table['stack_top']-224)
        assert context[3]&0x600==0 and context[4:]==(table['gopen_capture_descriptor'],0,table['stack_top'])
        if last_start is not None:
            assert rows[at][0]=='U'and rows[at][1]==last_start+struct.pack('<2Q',0,0x45584543534e4150),(profile,case,index,'actual CPL3 startup witness')
            if generation not in witnessed_generations:
                entry_witnesses.append(dict(generation=generation,observed_at_syscall=index,
                    actual_cpl3_snapshot_sha256=sha(rows[at][1]),selected_frame_sha256=sha(last_start),
                    user_gs_selector=0,user_gs_base_evidence='prior return and this entry measure both GS-base MSRs; selector is independent'))
                witnessed_generations.add(generation)
            at+=1;user_witnesses+=1
        saved=struct.pack('<16Q',*(regs[n]&U64 for n in SAVED));assert rows[at]==('B',saved);at+=1
        if nr in(3,32,8,72):
            label='L'if nr in(3,32)else'S';assert rows[at][0]==label
            phase,code,result=struct.unpack_from('<3Q',rows[at][1]);assert(phase,code,result)==(index+1,0,wanted&U64)and rows[at][1][24:]==bytes(88)
            (lifecycles if label=='L'else scalar).append(dict(phase=phase,syscall=nr,result=wanted));at+=1
        success=nr==59 and wanted==0
        if success:
            if profile=='single':model,published=old_single.publication(rows,at,model,prepared['payloads']['parent'],table,'ok')
            else:model,published=old_repeat.publication(rows,at,model,prepared['payloads'],table,generation,'ok')
            generation+=1;at+=4;published['call_sequence']=index;publications.append(published)
            new_rip,new_rsp=published['receipt_header'][6:8]
            assert new_rsp>=0x601800+176
        else:new_rip,new_rsp=rip,0x602000;setter_scenario.advance(model,item)
        call=dict(sequence=index,syscall=nr,result=wanted,successful_exec=success,raw_sha256=sha(original),context=context)
        if nr==60:
            assert wanted==0 and rows[at]==('O',original)
            assert rows[at+1][0]=='Z'and rows[at+1][1]==prepared['expected_state'];final=rows[at+1][1];at+=2;calls.append(call);assert at==len(rows);break
        assert [r[0]for r in rows[at:at+5]]==['O','C','V','R','K']
        assert rows[at][1]==original,(index,'original captured frame mutated')
        expected_saved=bytearray(saved)
        if success:struct.pack_into('<2Q',expected_saved,104,new_rip,0x202)
        q=struct.pack('<2Q',wanted&U64,new_rsp);assert rows[at+1]==('C',q)and rows[at+2]==('V',bytes(expected_saved))
        code,unchanged,expected=constructor_model(q,bytes(expected_saved),b'\xa9'*160);assert code==0 and unchanged==expected_saved
        if control and index==control['call_sequence']:
            expected=bytearray(expected);struct.pack_into('<Q',expected,control['frame_word']*8,control['replacement']);expected=bytes(expected)
        actual=rows[at+3][1];assert actual==expected,(profile,case,index,'selected frame')
        assert rows[at+4]==('K',struct.pack('<4Q',table['gopen_exec_selected_frame'],table['gopen_capture_descriptor'],0,table['stack_top']))
        call.update(selected_frame_sha256=sha(actual),selected_frame=list(struct.unpack('<20Q',actual)),selected_frame_distinct=True)
        if success:last_start=actual
        calls.append(call);at+=5
    if control:
        assert len(calls)==control['call_sequence']+1 and len(publications)==control['publications']and final is None
    else:
        assert len(calls)==len(sequence)and len(publications)==(1 if profile=='single'else 3)and final==prepared['expected_state']
        assert user_witnesses==len(sequence)-record['old_program_syscalls']
        assert len(entry_witnesses)==len(publications)
    return dict(calls=calls,publications=publications,raw_captures=len(calls),selected_returns=sum('selected_frame'in r for r in calls),
        scalar_calls=scalar,lifecycle_calls=lifecycles,actual_cpl3_entry_witnesses=user_witnesses,final_state_sha256=sha(final)if final else None,
        distinct_cpl3_entry_snapshots=entry_witnesses,
        original_capture_bytes_unchanged=True,terminal_exit_without_return=final is not None)


def observe(args,out,record,prepared,board,control=None):
    stem=record['profile']+'-'+record['case']+'-'+board;trace=out/(stem+'.trace');frames=out/(stem+'.frames');log=out/(stem+'.log')
    command=[args.qemu,'-accel','tcg','-machine',board,'-cpu','max','-m','128M','-display','none','-monitor','none','-serial','stdio','-no-reboot',
       '-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',record['image'],'-d','int','-D',str(trace),'-debugcon','file:'+str(frames),'-global','isa-debugcon.iobase=0xe9']
    r=subprocess.run(command,capture_output=True,timeout=30)
    log.write_bytes(r.stdout);(out/(stem+'.stderr')).write_bytes(r.stderr);(out/(stem+'.process.json')).write_text(json.dumps(dict(command=command,returncode=r.returncode),indent=2)+'\n')
    assert not r.stderr,r.stderr
    evidence=check_records(frames.read_bytes(),record,prepared,control);lines=r.stdout.splitlines();events=trace_events(trace)
    assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY')==1
    assert lines.count(b'HIA GUEST OPEN FRAME ADMITTED')==evidence['raw_captures']
    assert lines.count(old_single.PUBLISH)==len(evidence['publications'])
    assert lines.count(b'HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED')==sum(row[1]==59 and row[6]<0 for row in prepared['rows'][:evidence['raw_captures']])
    if not control:
        assert r.returncode==45 and lines.count(old_single.SUCCESS)==1 and not events,(stem,r.returncode,r.stdout[-2000:],events)
    else:
        assert r.returncode==35 and len(events)==1,(stem,r.returncode,events)
        e=events[0];assert(e['vector'],e['error'],e['cpl'],e['cs'],e['rip'],e['rsp'])==(14,control['error'],3,0x43,control['fault_rip'],control['rsp'])
        assert 'CR2='+format(control['cr2'],'016x')in trace.read_text()
        selected=evidence['calls'][-1]['selected_frame'];assert[e['registers'][n]for n in RAW[:15]]==selected[:15]
        fault_dump=trace.read_text().split('v=0e e=')[-1]
        assert re.search(r'GS =0000 0000000000000000\b',fault_dump)
        assert re.search(r'RFL=00000202\b',fault_dump)
    table=symbols(record['elf']);snapshot=raw_capture.msr_snapshot({'expected_lstar':table['native_vfs_syscall_dispatch']+raw_capture.HIGH},r.stdout.decode())
    assert sha(Path(record['elf']).read_bytes())==record['elf_sha256']and sha(Path(record['image']).read_bytes())==record['image_sha256']
    return dict(profile=record['profile'],case=record['case'],board=board,status='PASS'if not control else'DETECTED',exit_code=r.returncode,evidence=evidence,events=events,msrs=snapshot,
        frames_sha256=sha(frames.read_bytes()),trace_sha256=sha(trace.read_bytes()),log_sha256=sha(r.stdout),stderr_sha256=sha(r.stderr))


def frame_control(source,prepared,launch,kind):
    successes=[i for i,r in enumerate(prepared['rows'])if r[1]==59 and r[6]==0]
    index=successes[launch-1];old_count=prepared['old_calls']
    if index<old_count:tag=raw_capture.SEEDS['r15']
    else:
        pseudo=dict(tables=prepared['tables'],refusal_generation=0)
        tag=old_repeat.continuation_sites(pseudo)[index-old_count][1]
    value=0x602000 if kind=='stale-stack'else 0x500000
    field='rsp'if kind=='stale-stack'else'rip';word=18 if field=='rsp'else 15
    marker=b'block publish(pq:readbuf,ps:mutbuf,pf:mutbuf,prip:u64,prsp:u64,pflags:u64)\n'
    injection=f'''  control_zero:usize = const() {{"value":0}}
  control_r15_at:usize = const() {{"value":96}}
  control_nr:u64 = call(ps,control_zero) {{"function":"er_read_frame"}}
  control_result:u64 = call(pq,control_zero) {{"function":"er_read_req"}}
  control_r15:u64 = call(ps,control_r15_at) {{"function":"er_read_frame"}}
  control_exec:u64 = const() {{"value":59}}
  control_nil:u64 = const() {{"value":0}}
  control_tag:u64 = const() {{"value":{tag}}}
  control_is_exec:bool = compare.eq(control_nr,control_exec)
  control_success:bool = compare.eq(control_result,control_nil)
  control_target:bool = compare.eq(control_r15,control_tag)
  control_first:bool = bool.and(control_is_exec,control_success)
  control_hit:bool = bool.and(control_first,control_target)
  control_bad:u64 = const() {{"value":{value}}}
  control_value:u64 = select(control_hit,control_bad,p{field})
'''.encode()
    assert source.count(marker)==1;changed=source.replace(marker,marker+injection)
    old=f'wrote_{field}:u32 = call(pf,target_{field},p{field})'.encode()
    new=f'wrote_{field}:u32 = call(pf,target_{field},control_value)'.encode()
    assert changed.count(old)==1;changed=changed.replace(old,new)
    stage='child'if prepared['profile']=='repeat'and launch==2 else'parent'
    fault=(prepared['tables'][stage]['native_exec_after_snapshot']if field=='rsp'else value)
    cr2=(0x602000+(8 if prepared['profile']=='repeat'else 0))if field=='rsp'else value
    return changed,dict(call_sequence=index,publications=launch,frame_word=word,replacement=value,
        error=4 if field=='rsp'else 20,fault_rip=fault,cr2=cr2,rsp=0x602000 if field=='rsp'else 0x601f40,
        saved_r15_tag=tag,one_selected_word_changed=True)


def worker(args):
    os.chdir(ROOT);out=args.output.resolve();out.mkdir(parents=True,exist_ok=False);Path('build').mkdir(exist_ok=True)
    inputs=frozen();identities=dict(kernel=raw_capture.validate_kernel(args.kernel_compiler_dir),capture=raw_capture.validate_capture(args.capture_compiler_dir));execution=raw_capture.tools_identity(args.qemu,args.qemu_binary)
    report=dict(schema='heptakernel.native-raw-file-exec.v1',status='FAIL',inputs=inputs,toolchains=identities,execution_tools=execution,constructor_binding=constructor_binding(),builds=[],observations=[],controls=[],full_linux_acceptance='HOLD',all_target_code_hia=False)
    try:
        report['original_guard_refusal']=guard_refusal(out);derivations=derive(out);report['fixture_derivations']=derivations
        run(sys.executable,'tools/pack_boot_cases.py','tests/boot-cases.json','build/boot-cases.bin')
        base,config=compile_base(args);report['native_entry']=config
        profiles=('single','repeat')if args.profile=='all'else(args.profile,)
        for profile in profiles:
            for case in (('ok',)if args.development_quick else ('ok',*single_build.REFUSALS)if profile=='single'else('ok',*repeat_build.REFUSALS)):
                prepared=prepare_case(profile,case);record=link(out,prepared,base,config);report['builds'].append(record)
                for board in('pc','q35'):
                    report['observations'].append(observe(args,out,record,prepared,board));print(profile+'/'+case+'/'+board+': native raw capture + real exec PASS',flush=True)
                if profile=='single'and case=='ok':report['linux_single']=setter_exec.linux_reference(prepared['payloads']['parent'],out/'linux-single.json')
                if profile=='repeat'and case=='ok':report['linux_repeat']=repeat_test.linux_reference(prepared['payloads'],out/'linux-repeat.json')
        if not args.development_quick:
            source=(ROOT/SOURCE).read_bytes()
            for profile,launch,kind in(('single',1,'stale-stack'),('single',1,'unmapped-rip'),('repeat',2,'stale-stack'),('repeat',3,'unmapped-rip')):
                if profile not in profiles:continue
                name=kind+'-'+str(launch);prepared=prepare_case(profile,name)
                changed,spec=frame_control(source,prepared,launch,kind);path=out/(profile+'-'+name+'.hepta');path.write_bytes(changed)
                _,meta=compile_object(str(args.compiler),profile+'-'+name,changed,'f0','native_vfs_exec_return_frame','raw-file-exec-control')
                meta['source']=str(path);assert meta['native_text_sha256']!=base['native_vfs_exec_return_frame']['native_text_sha256']
                record=link(out,prepared,base,config,meta)
                runs=[observe(args,out,record,prepared,board,spec)for board in('pc','q35')]
                report['controls'].append(dict(case=profile+'-'+name,status='DETECTED',specification=spec,build=record,runs=runs))
                print(profile+'/'+name+': exact post-publication CPL3 fault on PC/Q35',flush=True)
        altered={r['path']:r['after_sha256']for r in derivations}
        for name,digest in inputs.items():assert sha((ROOT/name).read_bytes())==altered.get(name,digest),name
        assert identities==dict(kernel=raw_capture.validate_kernel(args.kernel_compiler_dir),capture=raw_capture.validate_capture(args.capture_compiler_dir))
        assert execution==raw_capture.tools_identity(args.qemu,args.qemu_binary)
        report.update(status='PASS',all_inputs_reread=True,guest_runs=len(report['observations'])+sum(len(c['runs'])for c in report['controls']))
    finally:(out/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in('compiler','kernel-compiler-dir','capture-compiler-dir'):ap.add_argument('--'+name,type=Path,required=True)
    ap.add_argument('--qemu',required=True);ap.add_argument('--qemu-binary',type=Path);ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--profile',choices=('single','repeat','all'),default='all');ap.add_argument('--development-quick',action='store_true');ap.add_argument('--workspace-worker',action='store_true');args=ap.parse_args()
    args.compiler=args.compiler.resolve();args.kernel_compiler_dir=args.kernel_compiler_dir.resolve();args.capture_compiler_dir=args.capture_compiler_dir.resolve()
    if args.workspace_worker:report=worker(args)
    else:
        out=args.output.resolve();out.mkdir(parents=True,exist_ok=False);workspace=out/'workspace';workspace.mkdir();inputs=frozen()
        for n in('arch','src','tests','tools','compatibility'):shutil.copytree(ROOT/n,workspace/n,ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
        command=[sys.executable,'-I','-S','-B',str(workspace/'tests/test_guest_native_raw_file_exec.py'),'--workspace-worker','--compiler',str(args.compiler),'--kernel-compiler-dir',str(args.kernel_compiler_dir),'--capture-compiler-dir',str(args.capture_compiler_dir),'--qemu',args.qemu,'--output',str(out/'run'),'--profile',args.profile]
        if args.qemu_binary:command+=['--qemu-binary',str(args.qemu_binary.resolve())]
        if args.development_quick:command+=['--development-quick']
        p=subprocess.run(command,cwd=workspace);report=json.loads((out/'run/report.json').read_text())
        assert report['inputs']==inputs
        for n,d in inputs.items():assert sha((ROOT/n).read_bytes())==d,n
        report.update(isolated_workspace=str(workspace),worker_exit=p.returncode,live_inputs_reread=True)
        (out/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
        assert p.returncode==0 and report['status']=='PASS'
    print(json.dumps({k:report[k]for k in('status','guest_runs')}),flush=True)
if __name__=='__main__':main()
