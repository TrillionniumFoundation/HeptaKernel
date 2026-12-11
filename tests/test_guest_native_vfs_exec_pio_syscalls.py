#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual exec, raw R10 positional I/O and complete cursor/pin receipts."""
from __future__ import annotations
import argparse
import ctypes as C
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'));sys.path.insert(0,str(ROOT))
import test_guest_native_raw_file_exec as raw
import vfs_exec_pio_scenario as scenario
import vfs_exec_pio_syscall_support as support
import linux_io_environment
import linux_vfs_exec_reference
from linux_exec_reference import shmem_exec_files
from test_x86_vfs_exec_pio_syscalls import mutations
from build_guest_open import compile_object,run,sha,symbols

SOURCE='src/x86_vfs_exec_pio_syscalls.hepta'
OBSERVER='tests/fixtures/vfs_exec_pio_syscall_observer.S'
FAULTS='tests/fixtures/vfs_exec_pio_faults.inc.S'
FIRST_IO=47
U64=(1<<64)-1
CASES={'ok':(None,None),'bad-pin':('bad-pin',None),'bad-pin-unchecked':('bad-pin','skip-pin-check'),
       'active-writer':('active-writer',None),'active-writer-unchecked':('active-writer','skip-active-writer-check'),
       **{name:(None,name)for name in scenario.CONTROL_END}}
BRIDGE='''gopen_pio:
    /* NON-HIA ABI transport only; no FD, pin, or transfer decision. */
    leaq gopen_saved(%rip), %rdi
    movl $128, %esi
    movl $0x600000, %edx
    movl $4096, %ecx
    leaq gopen_state(%rip), %r8
    movl $9024, %r9d
    call native_vfs_exec_pio_syscalls
    movslq %eax, %rax
    jmp gopen_dispatch_return

'''


def frozen():
    names=set(raw.frozen())
    names.update((SOURCE,OBSERVER,FAULTS,scenario.PROGRAM,
      'src/x86_vfs_io_syscalls.hepta','src/x86_vfs_exec_io_syscalls.hepta'))
    for module in tuple(sys.modules.values()):
        filename=getattr(module,'__file__',None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(ROOT)and path.is_file():names.add(str(path.relative_to(ROOT)))
    return{name:sha((ROOT/name).read_bytes())for name in sorted(names)}


def derive(out):
    records=[]
    def replace(name,before,after,reason):
        path=ROOT/name;assert path.read_bytes()==before
        index=len(records);old=out/'io-derivations'/str(index)/'original'/name;new=out/'io-derivations'/str(index)/'derived'/name
        old.parent.mkdir(parents=True,exist_ok=True);new.parent.mkdir(parents=True,exist_ok=True)
        old.write_bytes(before);new.write_bytes(after);path.write_bytes(after)
        records.append(dict(path=name,before_sha256=sha(before),after_sha256=sha(after),original=str(old),derived=str(new),reason=reason))
    name='tests/guest_file_exec_program.S';before=(ROOT/name).read_bytes()
    replace(name,before,(ROOT/scenario.PROGRAM).read_bytes(),'New 33-call ELF workload; common checks preserve all argument and nonvolatile registers.')
    name='arch/x86_64/vfs_guest_open_pio.inc.S';before=(ROOT/name).read_bytes()
    a=before.index(b'gopen_pio:\n');b=before.index(b'.pushsection .data.boot',a)
    replace(name,before,before[:a]+BRIDGE.encode()+before[b:],
      'One native positional call replaces assembly admission/planning/publication; original sentinel data is retained.')
    name='arch/x86_64/vfs_guest_open.inc.S';before=(ROOT/name).read_bytes()
    marker=b'gopen_dispatch:\n';assert before.count(marker)==1
    after=before.replace(marker,marker+b'#include "../../tests/fixtures/vfs_exec_pio_faults.inc.S"\n')
    replace(name,before,after,'Test-only malformed-state injection before the original dispatch snapshot; absent in normal and semantic-control guests.')
    name='arch/x86_64/vfs_guest_file_exec.inc.S';before=(ROOT/name).read_bytes()
    old=b'cmpq %rax, 0x601ff8';assert before.count(old)==1
    replace(name,before,before.replace(old,b'cmpq %rax, 0x601fa0'),
      'Observe the continuous actual user stack canary below the compact program argument scratch; no state or result change.')
    records.extend(raw.derive(out/'raw-derivations'))
    name=raw.FIXTURE;before=(ROOT/name).read_bytes()
    old=b'''    movabsq $0x735441434b475541, %rax
    cmpq %rax, 0x601ff8
    jne gopen_bad_state
'''
    assert before.count(old)==1
    after=b'''    movabsq $0x735441434b475541, %rax
    /* The pre-exec workload owns its original top-of-stack canary. The
     * published program keeps the same value below its argument scratch and
     * checks it after every native return. Never skip either comparison. */
    cmpq $0, gopen_state+9008(%rip)
    jne .Lexec_pio_published_canary
    cmpq %rax, 0x601ff8
    jne gopen_bad_state
    jmp .Lexec_pio_canary_admitted
.Lexec_pio_published_canary:
    cmpq %rax, 0x601fa0
    jne gopen_bad_state
.Lexec_pio_canary_admitted:
'''
    replace(name,before,before.replace(old,after),
      'Retain exact pre-exec and post-exec canary checks at each workload-owned address; original raw-capture production guard is unchanged.')
    return records


def program(fault):
    stem=Path('build/exec-pio-program');flags=[]
    if fault:flags=['-DHEPTAKERNEL_EXEC_PIO_'+fault.replace('-','_').upper()+'=1']
    run('cc',*flags,'-c','-m64','-nostdlib','-fno-pie','tests/guest_file_exec_program.S','-o',stem.with_suffix('.o'))
    linker=stem.with_suffix('.ld');linker.write_text('SECTIONS { . = 0x4000b0; .text : { *(.text) } /DISCARD/ : { *(.note*) *(.eh_frame*) } }\n')
    run('ld','-T',linker,'-o',stem.with_suffix('.elf'),stem.with_suffix('.o'))
    image=raw.initial.elf_image(raw.text_section(stem.with_suffix('.elf'))[1]);stem.with_suffix('.bin').write_bytes(image)
    table=symbols(stem.with_suffix('.elf'));sites=sorted((int(n.removeprefix('exec_site_')),a)for n,a in table.items()if n.startswith('exec_site_'))
    assert len(sites)==33
    for i,a in sites:assert image[a-0x400000:a-0x400000+2]==b'\x0f\x05'and table['exec_return_'+str(i)]==a+2
    return image,table,sites


def prepare(case):
    fault,mutant=CASES[case];payload,table,sites=program(fault)
    before=raw.single_build.prefix
    try:raw.single_build.prefix=scenario.prefix;old,total=raw.single_build.make_calls(payload,table,sites)
    finally:raw.single_build.prefix=before
    sequence=old+scenario.suffix();assert sequence==scenario.sequence(payload)and len(sequence)==71
    normal=scenario.history(payload)
    history=scenario.history(payload,case,table)if case in scenario.CONTROL_END else normal
    rows=[entry['case']for entry in history]
    state_before=normal[FIRST_IO]['before'];obj=struct.unpack_from('<Q',state_before,6*32+8)[0]
    mode_at=384+48*(obj-1)+24;assert struct.unpack_from('<Q',state_before,mode_at)[0]==1
    beta_obj=struct.unpack_from('<Q',normal[55]['before'],2*32+8)[0]
    assert beta_obj==2 and 384+48*(beta_obj-1)+16==448
    if fault:
        result=-5 if not mutant else 4 if fault=='bad-pin'else 1
        rows=sequence[:FIRST_IO+1]
        rows[FIRST_IO]=('pread',17,6,0x600800,4,1,result,b'ELF\x02')if fault=='bad-pin'else('pwrite',18,6,0x600800,1,1,result,b'\0')
    Path('build/guest-file-exec-program.bin').write_bytes(payload)
    Path('build/guest-file-exec-initial-state.bin').write_bytes(raw.initial.encode(raw.initial.Model()))
    Path('build/guest-file-exec-expected-state.bin').write_bytes(scenario.expected_state(payload))
    return dict(profile='single',case=case,fault=fault,mutant=mutant,payloads={'parent':payload},tables={'parent':table},sites=sites,
      old_calls=len(old),calls=total,rows=rows,expected_state=scenario.expected_state(payload),history=history,normal_history=normal,
      writer_mode_at=mode_at,refusal_generation=0)


def compile_base(args):
    objects,config=raw.compile_base(args)
    for alias in ('gopen_pram_f0','gopen_pio_admit_f0'):
        assert alias in objects;del objects[alias]
    _,meta=compile_object(str(args.compiler),'native_vfs_exec_pio_syscalls',(ROOT/SOURCE).read_bytes(),'f0','native_vfs_exec_pio_syscalls','exec-pio')
    meta.update(source=SOURCE,compiler_sha256=sha(args.compiler.read_bytes()));objects['native_vfs_exec_pio_syscalls']=meta
    return objects,config


def link(out,prepared,base,config,mutant=None):
    case=prepared['case'];objects={name:dict(meta)for name,meta in base.items()}
    if mutant:objects['native_vfs_exec_pio_control']=mutant
    for meta in objects.values():meta['object']=str(Path(meta['object']).resolve())
    flags=['HEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP','HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN','HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO',
      'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK','HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_TRUNCATE','HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC',
      'HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE','HEPTAKERNEL_NATIVE_VFS_SCALAR_SYSCALLS','HEPTAKERNEL_NATIVE_VFS_LIFECYCLE_SYSCALLS',raw.FLAG,*config['flags']]
    if prepared['fault']:
        flags.extend(('HEPTAKERNEL_EXEC_PIO_'+prepared['fault'].replace('-','_').upper(),
          'EXEC_PIO_ACTIVE_OFD_MODE_AT='+str(prepared['writer_mode_at'])))
    definitions=['-D'+flag if'='in flag else'-D'+flag+'=1'for flag in flags]
    boot=out/(case+'-boot.o');observer=out/(case+'-observer.o');elf=out/(case+'.elf');image=out/(case+'-multiboot.elf')
    run('cc',*definitions,'-c','-m64','-nostdlib','-fno-pie','-o',boot,'arch/x86_64/boot.S')
    privileged=raw.raw_capture.boot_checks(boot);disassembly=subprocess.check_output(['objdump','-dr',boot],text=True)
    assert all(name not in disassembly for name in('gopen_entry','gopen_pram_f0','gopen_pio_admit_f0','gopen_dup_f0','gopen_close_f0','gopen_flags_f0','native_restore_user_frame'))
    assert disassembly.count('native_vfs_exec_pio_syscalls')==1 and disassembly.count('native_vfs_exec_return_frame')==1
    run('cc',*(['-DHEPTAKERNEL_EXEC_PIO_CONTROL=1']if mutant else []),'-c','-m64','-nostdlib','-fno-pie','-o',observer,OBSERVER)
    run('ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','--wrap=native_vfs_exec_pio_syscalls',
      '-T','arch/x86_64/linker.ld','-o',elf,boot,observer,*[meta['object']for meta in objects.values()])
    assert not subprocess.check_output(['nm','-u',elf]).strip();run('objcopy','-O','elf32-i386',elf,image)
    bound=raw.single_build.verify_linked(elf,image,objects,prepared['payloads']['parent'],prepared['sites'],prepared['old_calls']);table=symbols(elf)
    spans=sorted((table[n],table[n]+size,n)for n,size in(
      ('gopen_saved',128),('gopen_state',9024),('exec_pio_observation_count',8),('exec_pio_observation',26560),
      ('gopen_capture_descriptor',16),('gopen_capture_frame',8),('gopen_capture_context',56),('gopen_exec_selected_frame',160),
      ('gexec_tx',13456),('gexec_reply',9024),('gexec_tables_a',12288),('gexec_tables_b',12288),('stack_bottom',262144)))
    assert all(0x100000<=a<b<=0x400000 for a,b,_ in spans)and all(a[1]<=b[0]for a,b in zip(spans,spans[1:]))
    fixtures={}
    for name in('constants.inc.S','user-calls.inc.S','return-sites.inc.S','initial-state.bin','expected-state.bin','program.bin'):
        data=Path('build/guest-file-exec-'+name).read_bytes();p=out/(case+'-'+name);p.write_bytes(data);fixtures[str(p)]=sha(data)
    return dict(profile='single',case=case,elf=str(elf),image=str(image),elf_sha256=sha(elf.read_bytes()),image_sha256=sha(image.read_bytes()),
      objects=objects,binding=bound,owned_spans=spans,assembly_privilege_sites=privileged,fixtures=fixtures,
      observer_object=str(observer),observer_object_sha256=sha(observer.read_bytes()),old_program_syscalls=prepared['old_calls'],
      calls=prepared['calls'],tables=prepared['tables'],refusal_generation=0,full_register_user_checks=True,
      actual_state_bytes=9024,actual_user_window=[0x600000,4096],removed_positional_backends=['gopen_pram_f0','gopen_pio_admit_f0'],
      sequential_path_is_original=True,control_selected_only_after_exec=bool(mutant),raw_terminal_unchanged=True)


def capture_records(data,record,prepared):
    """Full raw capture/return checks, including partial deliberate UD2 cases.

    The prefix model supplies the actual native publication expectation. The
    separate full I/O observer below checks every post-exec data/state effect.
    """
    rows=raw.parse(data);table=symbols(record['elf']);sequence=prepared['rows'];at=1
    assert rows[0]==('G',struct.pack('<3Q',0,0,table['gopen_capture_descriptor']))
    model=raw.initial.Model();calls=[];publications=[];last_start=None;witnesses=0;final=None
    while at<len(rows):
        index=len(calls);item=sequence[index];kind,nr,a,b,c,d,wanted,_=item
        assert [x[0]for x in rows[at:at+2]]==['A','H']
        original=rows[at][1];context=struct.unpack('<7Q',rows[at+1][1]);at+=2
        rip=(0x400000+table['gopen_return_'+str(index)]-table['gopen_user_start'])if index<record['old_program_syscalls']else record['tables']['parent']['exec_return_'+str(index-record['old_program_syscalls'])]
        regs=dict(raw.raw_capture.SEEDS,rax=nr,rdi=a,rsi=b,rdx=c,r10=d,rcx=rip,r11=0x202,rip=rip,flags=0x202,rsp=0x602000,cs=0x43,ss=0x3b)
        expected=struct.pack('<20Q',*(regs[n]&U64 for n in raw.RAW));assert original==expected,(prepared['case'],index,'raw frame')
        assert context[:3]==(index+1,table['stack_top']-160,table['stack_top']-224)
        assert context[3]&0x600==0 and context[4:]==(table['gopen_capture_descriptor'],0,table['stack_top'])
        if last_start is not None:
            assert rows[at]==('U',last_start+struct.pack('<2Q',0,0x45584543534e4150));at+=1;witnesses+=1
        saved=struct.pack('<16Q',*(regs[n]&U64 for n in raw.SAVED));assert rows[at]==('B',saved);at+=1
        if nr in(3,32,8,72):
            label='L'if nr in(3,32)else'S';assert rows[at][0]==label
            phase,code,result=struct.unpack_from('<3Q',rows[at][1]);assert(phase,code,result)==(index+1,0,wanted&U64)and rows[at][1][24:]==bytes(88);at+=1
        success=nr==59 and wanted==0
        if success:
            model,published=raw.old_single.publication(rows,at,model,prepared['payloads']['parent'],table,'ok')
            published['call_sequence']=index;publications.append(published);at+=4
            new_rip,new_rsp=published['receipt_header'][6:8];assert new_rsp>=0x601800+176
        else:
            new_rip,new_rsp=rip,0x602000
            if index<record['old_program_syscalls']:raw.setter_scenario.advance(model,item)
        call=dict(sequence=index,syscall=nr,result=wanted,successful_exec=success,raw_sha256=sha(original),saved=saved.hex(),context=context)
        if nr==60:
            assert wanted==0 and rows[at]==('O',original)and rows[at+1]==('Z',prepared['expected_state'])
            final=rows[at+1][1];at+=2;calls.append(call);assert at==len(rows);break
        assert [r[0]for r in rows[at:at+5]]==['O','C','V','R','K']and rows[at][1]==original
        expected_saved=bytearray(saved)
        if success:struct.pack_into('<2Q',expected_saved,104,new_rip,0x202)
        q=struct.pack('<2Q',wanted&U64,new_rsp);assert rows[at+1]==('C',q)and rows[at+2]==('V',bytes(expected_saved))
        code,unchanged,expected=raw.constructor_model(q,bytes(expected_saved),b'\xa9'*160)
        assert code==0 and unchanged==expected_saved and rows[at+3][1]==expected
        assert rows[at+4]==('K',struct.pack('<4Q',table['gopen_exec_selected_frame'],table['gopen_capture_descriptor'],0,table['stack_top']))
        call.update(selected_frame=list(struct.unpack('<20Q',expected)),selected_frame_sha256=sha(expected))
        if success:last_start=expected
        calls.append(call);at+=5
    expected_count=len(sequence)
    assert len(calls)==expected_count and len(publications)==1
    assert witnesses==expected_count-record['old_program_syscalls']
    assert(final is None)if prepared['fault']or prepared['mutant']else(final==prepared['expected_state'])
    return dict(calls=calls,raw_captures=len(calls),selected_returns=sum('selected_frame'in row for row in calls),publications=publications,
      actual_cpl3_startup_witnesses=witnesses,final_state_sha256=sha(final)if final else None,original_capture_bytes_unchanged=True)


def io_records(data):
    size=26560;assert len(data)%size==0;rows=[]
    for at in range(0,len(data),size):
        record=data[at:at+size];counter,ql,ul,sl,value,qp,up,sp=struct.unpack_from('<8Q',record)
        assert(counter,ql,ul,sl)==(len(rows)+1,128,4096,9024)and value<=0xffffffff
        rows.append(dict(counter=counter,result=C.c_int32(value).value,raw_u32=value,qptr=qp,uptr=up,sptr=sp,
          input_before=record[64:192],user_before=record[192:4288],state_before=record[4288:13312],
          input_after=record[13312:13440],user_after=record[13440:17536],state_after=record[17536:26560]))
    return rows


def negative_expectation(prepared,user):
    model=raw.initial.Model();generation=1;active=0
    for case in scenario.sequence(prepared['payloads']['parent'])[:FIRST_IO]:
        if case[1]==59 and case[6]==0:raw.initial.close_exec(model);generation=2;active=1
        else:scenario.advance(model,case)
    pin=raw.initial.encode(model,generation,active)[8992:]
    if prepared['fault']=='bad-pin':pin=pin[:24]+struct.pack('<Q',struct.unpack_from('<Q',pin,24)[0]^1)
    else:
        obj=model.fds[6][1];model.ofds[obj][3]=3
    before=model.encode()+pin
    after_user=user;after=before
    if prepared['mutant']:
        nr=prepared['rows'][FIRST_IO][1];count=prepared['rows'][FIRST_IO][4]
        value,part=model.operate(nr-12,6,count,1,user=user[0x800:0x800+count])
        assert value==prepared['rows'][FIRST_IO][6]
        after_user=user[:0x800]+part+user[0x800+count:];after=model.encode()+pin
    return before,after_user,after


def observe(args,out,record,prepared,board):
    case=prepared['case'];stem=case+'-'+board;table=symbols(record['elf'])
    trace=out/(stem+'.trace');frames=out/(stem+'.frames');states=out/(stem+'.states');log=out/(stem+'.log')
    command=[args.qemu,'-accel','tcg','-machine',board,'-cpu','max','-m','128M','-display','none','-monitor','none','-serial','stdio','-no-reboot',
      '-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',record['image'],'-d','int','-D',str(trace),
      '-chardev','file,id=capture,path='+str(frames),'-device','isa-debugcon,iobase=0xe9,chardev=capture',
      '-chardev','file,id=states,path='+str(states),'-device','isa-debugcon,iobase=0xe8,chardev=states']
    process=subprocess.run(command,capture_output=True,timeout=30)
    log.write_bytes(process.stdout);(out/(stem+'.stderr')).write_bytes(process.stderr)
    (out/(stem+'.process.json')).write_text(json.dumps(dict(command=command,returncode=process.returncode),indent=2)+'\n')
    assert not process.stderr
    captured=capture_records(frames.read_bytes(),record,prepared);observed=io_records(states.read_bytes())
    indices=[i for i,row in enumerate(prepared['rows'])if row[1]in(17,18)]
    assert len(indices)==len(observed)
    assert len(observed)==18 if case=='ok'else len(observed)>3
    joined=[];disagreements=[]
    for index,item in zip(indices,observed):
        kind,nr,fd,address,count,offset,wanted,payload=prepared['rows'][index]
        assert item['input_before']==item['input_after']==bytes.fromhex(captured['calls'][index]['saved'])
        assert(item['qptr'],item['uptr'],item['sptr'])==(table['gopen_saved'],0x600000,table['gopen_state'])
        assert item['result']==wanted and item['raw_u32']==wanted&0xffffffff,(case,index,'actual result',item['result'],wanted)
        assert struct.unpack_from('<Q',item['input_before'],64)[0]==offset&U64
        if prepared['fault']and index==FIRST_IO:
            expected_page=bytearray(4096);expected_page[0xf00:0xf06]=b'alpha\0';expected_page[0xf10:0xf15]=b'beta\0'
            assert item['user_before']==expected_page
            before,user,after=negative_expectation(prepared,item['user_before'])
        else:
            entry=prepared['history'][index];before=entry['before'];after=entry['after'];user=bytearray(item['user_before'])
            if nr==17 and wanted>0:user[address-0x600000:address-0x600000+wanted]=entry['read_bytes']
            if nr==18 and wanted>0:assert user[address-0x600000:address-0x600000+count]==payload
        assert item['state_before']==before and item['state_after']==after and item['user_after']==user,(case,index,'complete native positional effects')
        assert item['state_after'][8992:]==item['state_before'][8992:]
        prefix_unchanged=item['state_after'][:768]==item['state_before'][:768]
        if case!='store-shared-ofd-cursor':assert prefix_unchanged
        if nr==17:assert item['state_after']==item['state_before']
        if wanted<=0:assert item['state_after']==item['state_before']and item['user_after']==item['user_before']
        normal=prepared['normal_history'][index]
        normal_user=bytearray(item['user_before'])
        normal_value=normal['case'][6]
        if nr==17 and normal_value>0:normal_user[address-0x600000:address-0x600000+normal_value]=normal['read_bytes']
        normal_equal=(before==normal['before']and after==normal['after']and wanted==normal_value and bytes(user)==bytes(normal_user))
        if case in scenario.CONTROL_END and not normal_equal:disagreements.append(index)
        changed=[i for i,(a,b)in enumerate(zip(before,after))if a!=b]
        joined.append(dict(phase=index,nr=nr,result=wanted,raw_r10=offset&U64,native_u32=item['raw_u32'],native_record=item['counter'],
          state_before_sha256=sha(before),state_after_sha256=sha(after),user_before_sha256=sha(item['user_before']),user_after_sha256=sha(bytes(user)),
          pin_before=list(struct.unpack_from('<4Q',before,8992)),pin_after=list(struct.unpack_from('<4Q',after,8992)),
          changed_state_offsets=changed,fd_ofd_prefix_unchanged=prefix_unchanged,complete_state_and_user_match=True,
          unchanged_production_model_equal=normal_equal,after_actual_exec=index>=record['old_program_syscalls']))
    lines=process.stdout.splitlines();events=raw.trace_events(trace)
    assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY')==1
    assert lines.count(b'HIA GUEST OPEN FRAME ADMITTED')==captured['raw_captures']and lines.count(raw.old_single.PUBLISH)==1
    assert lines.count(b'HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED')==5
    if case=='ok':
        assert process.returncode==45 and not events and lines.count(raw.old_single.SUCCESS)==1
        status='PASS'
    else:
        assert process.returncode==35 and len(events)==1
        event=events[0];rip=prepared['tables']['parent']['exec_bad'if prepared['mutant']else'exec_refusal_done']
        assert(event['vector'],event['error'],event['cpl'],event['cs'],event['rip'],event['rsp'])==(6,0,3,0x43,rip,0x602000)
        marker=b'HIA GUEST OPEN USER MISMATCH'if prepared['mutant']else b'HIA GUEST OPEN STATE MISMATCH'
        assert lines.count(marker)==1
        status='DETECTED'if prepared['mutant']else'REFUSED'
        if case in scenario.CONTROL_END:
            assert captured['raw_captures']==scenario.CONTROL_END[case][0]+1
            assert disagreements and disagreements[0]==scenario.CONTROL_END[case][1],(case,disagreements)
    msrs=raw.raw_capture.msr_snapshot({'expected_lstar':table['native_vfs_syscall_dispatch']+raw.raw_capture.HIGH},process.stdout.decode())
    raw.single_build.verify_linked(Path(record['elf']),Path(record['image']),record['objects'],prepared['payloads']['parent'],prepared['sites'],prepared['old_calls'])
    assert sha(Path(record['elf']).read_bytes())==record['elf_sha256']and sha(Path(record['image']).read_bytes())==record['image_sha256']
    return dict(case=case,board=board,status=status,exit_code=process.returncode,raw_captures=captured['raw_captures'],native_pio_calls=len(observed),
      pread_calls=sum(prepared['rows'][i][1]==17 for i in indices),pwrite_calls=sum(prepared['rows'][i][1]==18 for i in indices),
      native_pio_after_exec=sum(i>=record['old_program_syscalls']for i in indices),
      raw_evidence=captured,joined=joined,events=events,msrs=msrs,trace_sha256=sha(trace.read_bytes()),frames_sha256=sha(frames.read_bytes()),
      states_sha256=sha(states.read_bytes()),log_sha256=sha(process.stdout),pin32_never_written_by_native_pio=True,
      fault_injection=prepared['fault'],compiler_control=prepared['mutant'],first_production_model_disagreement=disagreements[0]if disagreements else None)


def linux_reference(image,path,*,syscall_high32=0):
    assert isinstance(syscall_high32,int)and 0<=syscall_high32<=U64 and not syscall_high32&0xffffffff
    if linux_vfs_exec_reference.configured():
        return linux_vfs_exec_reference.linux_reference(image,path,
            prefix_rows=raw.setter_scenario.prefix(image),model_factory=raw.initial.Model,
            advance=raw.setter_scenario.advance,final_beta=scenario.BETA_FINAL,syscall_high32=syscall_high32)
    assert sys.platform=='linux'and os.uname().machine=='x86_64';native_call=raw.setter_exec.raw_syscall()
    def system_call(number,*arguments):
        if syscall_high32:assert number in(3,8,18,32,59,72,77,257)
        return native_call(number|syscall_high32,*arguments)
    path=Path(path)
    environment_path=path.with_name(path.stem+'-environment.json')
    execution_path=path.with_name(path.stem+'-execution.json')
    prefix_path=path.with_name(path.stem+'-prefix.stdout')
    with shmem_exec_files(image,'hepta-native-pio-exec-')as(root,backing):
        environment=linux_io_environment.collect(root)
        environment['subject_elf_sha256']=sha(image)
        environment['reference_backing']=backing
        environment_path.write_text(json.dumps(environment,sort_keys=True,indent=2)+'\n')
        read,write=os.pipe();report_fd=system_call(72,write,1030,64);assert report_fd>=64;os.close(write)
        names={raw.initial.PATH:C.create_string_buffer(b'alpha'),raw.initial.BETA:C.create_string_buffer(b'beta'),raw.initial.MISSING:C.create_string_buffer(b'alphb')}
        argument=C.create_string_buffer(b'alpha');argv=(C.c_void_p*2)(C.addressof(argument),0)
        pid=os.fork()
        if pid==0:
            try:
                os.chdir(root)
                for fd in range(64):system_call(3,fd)
                model=raw.initial.Model();history=[]
                for phase,case in enumerate(raw.setter_scenario.prefix(image)):
                    kind,nr,a,b,c,d,wanted,payload=case
                    if kind=='open':value=system_call(nr,a,C.addressof(names[b]),c,d)
                    elif kind=='pwrite':data=C.create_string_buffer(payload);value=system_call(nr,a,C.addressof(data),c,d)
                    elif kind=='exec':value=system_call(nr,C.addressof(names[a]),-1 if b==-1 else C.addressof(argv),c)
                    elif kind in('dup','close'):value=system_call(nr,a)
                    elif kind=='truncate':value=system_call(nr,a,b)
                    elif kind in('seek','setfd','fcntl'):value=system_call(nr,a,b,c)
                    else:raise AssertionError(kind)
                    assert value==wanted,(phase,case,value)
                    raw.setter_scenario.advance(model,case);descriptors={}
                    for fd,(_,obj,clo)in enumerate(model.fds):
                        flag=system_call(72,fd,1,0)
                        if obj is None:assert flag==-9;continue
                        cursor=system_call(8,fd,0,1);assert flag==int(clo)and cursor==model.ofds[obj][2],(phase,fd,flag,cursor)
                        descriptors[str(fd)]=dict(cloexec=flag,cursor=cursor)
                    history.append(dict(phase=phase,kind=kind,syscall=nr,result=value,descriptors=descriptors))
                assert os.pread(6,4096,0)==image and os.pread(2,4096,0)==b'UVWXYZ'
                os.write(report_fd,json.dumps(dict(status='READY_FOR_EXEC',prefix=history)).encode())
                value=system_call(59,C.addressof(names[raw.initial.PATH]),C.addressof(argv),0)
                raise AssertionError(('successful exec unexpectedly returned',value))
            except BaseException as error:
                os.write(report_fd,('\nERROR '+repr(error)).encode());os._exit(111)
        os.close(report_fd);chunks=[]
        while True:
            chunk=os.read(read,65536)
            if not chunk:break
            chunks.append(chunk)
        os.close(read);_,status=os.waitpid(pid,0);text=b''.join(chunks)
        prefix_path.write_bytes(text)
        execution=dict(schema='heptakernel.linux-pio-exec-observation.v1',diagnostic_only=True,
            subject_elf_sha256=sha(image),raw_wait_status=status,normal_exit=os.WIFEXITED(status),
            exit_status=os.WEXITSTATUS(status)if os.WIFEXITED(status)else None,
            signal=os.WTERMSIG(status)if os.WIFSIGNALED(status)else None,
            core_dumped=bool(os.WCOREDUMP(status)),prefix_bytes=len(text),prefix_sha256=sha(text),
            complete_prefix_stdout=str(prefix_path),environment=str(environment_path),
            environment_sha256=sha(environment_path.read_bytes()),reference_backing=backing,
            comparison_expectations_unchanged=True)
        execution_path.write_text(json.dumps(execution,sort_keys=True,indent=2)+'\n')
        assert os.WIFEXITED(status)and os.WEXITSTATUS(status)==0,(status,text)
        observed=json.loads(text);assert observed['status']=='READY_FOR_EXEC'
        assert(root/'alpha').read_bytes()==image and(root/'beta').read_bytes()==scenario.BETA_FINAL
        report=dict(status='PASS',linux_release=os.uname().release,file_sha256=sha(image),file_bytes=len(image),
            matching_raw_prefix_calls=len(observed['prefix']),prefix=observed['prefix'],actual_execve_entered_identical_elf=True,
            environment_observation=str(environment_path),execution_observation=str(execution_path),
            program_exit_status=0,final_beta_hex=scenario.BETA_FINAL.hex(),reference_backing=backing,full_linux_acceptance='HOLD')
    path.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');return report


def worker(args):
    os.chdir(ROOT);out=args.output.resolve();out.mkdir(parents=True,exist_ok=False);Path('build').mkdir(exist_ok=True)
    inputs=frozen();identity=dict(kernel=raw.raw_capture.validate_kernel(args.kernel_compiler_dir),capture=raw.raw_capture.validate_capture(args.capture_compiler_dir))
    execution=raw.raw_capture.tools_identity(args.qemu,args.qemu_binary)
    report=dict(schema='heptakernel.native-vfs-exec-pio-guest.v1',status='FAIL',inputs=inputs,source_binding=support.binding(),toolchains=identity,
      execution_tools=execution,builds=[],observations=[],full_linux_acceptance='HOLD',all_target_code_hia=False,general_faultable_user_copy=False,
      active_writer_gate_is_explicit_new_profile_invariant=True)
    try:
        report['original_raw_guard_refusal']=raw.guard_refusal(out);derivations=derive(out);report['fixture_derivations']=derivations
        run(sys.executable,'tools/pack_boot_cases.py','tests/boot-cases.json','build/boot-cases.bin')
        base,config=compile_base(args);report['native_entry']=config;controls={}
        for case in CASES:
            prepared=prepare(case);mutant=None
            if prepared['mutant']:
                name=prepared['mutant']
                if name not in controls:
                    changed,_,_=mutations((ROOT/SOURCE).read_bytes())['store-ofd-cursor'if name=='store-shared-ofd-cursor'else name]
                    if name=='store-shared-ofd-cursor':
                        old=b'bad_at:u64 = const() {"value":400}';assert changed.count(old)==1
                        changed=changed.replace(old,b'bad_at:u64 = const() {"value":448}')
                    path=out/(name+'.hepta');path.write_bytes(changed)
                    _,meta=compile_object(str(args.compiler),name,changed,'f0','native_vfs_exec_pio_control','exec-pio-control');meta['source']=str(path)
                    assert meta['native_text_sha256']!=base['native_vfs_exec_pio_syscalls']['native_text_sha256'];controls[name]=meta
                mutant=controls[name]
            record=link(out,prepared,base,config,mutant);report['builds'].append(record)
            if case=='ok':report['linux_reference']=linux_reference(prepared['payloads']['parent'],out/'linux-reference.json')
            for board in('pc','q35'):
                report['observations'].append(observe(args,out,record,prepared,board));print(case+'/'+board+': actual exec and native full9024 positional I/O '+report['observations'][-1]['status'],flush=True)
        altered={r['path']:r['after_sha256']for r in derivations}
        for name,digest in inputs.items():assert sha((ROOT/name).read_bytes())==altered.get(name,digest),name
        assert identity==dict(kernel=raw.raw_capture.validate_kernel(args.kernel_compiler_dir),capture=raw.raw_capture.validate_capture(args.capture_compiler_dir))
        assert execution==raw.raw_capture.tools_identity(args.qemu,args.qemu_binary)
        positive=[r for r in report['observations']if r['case']=='ok']
        report.update(status='PASS',all_inputs_reread=True,guest_runs=len(report['observations']),positive_raw_captures=sum(r['raw_captures']for r in positive),
          positive_native_pio_calls=sum(r['native_pio_calls']for r in positive),positive_pread_calls=sum(r['pread_calls']for r in positive),
          positive_pwrite_calls=sum(r['pwrite_calls']for r in positive),actual_exec_publications=len(report['observations']))
    finally:(out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    return report


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in('compiler','kernel-compiler-dir','capture-compiler-dir'):ap.add_argument('--'+name,type=Path,required=True)
    ap.add_argument('--qemu',required=True);ap.add_argument('--qemu-binary',type=Path);ap.add_argument('--output',type=Path,required=True);ap.add_argument('--workspace-worker',action='store_true');args=ap.parse_args()
    args.compiler=args.compiler.resolve();args.kernel_compiler_dir=args.kernel_compiler_dir.resolve();args.capture_compiler_dir=args.capture_compiler_dir.resolve()
    if args.workspace_worker:report=worker(args)
    else:
        out=args.output.resolve();out.mkdir(parents=True,exist_ok=False);workspace=out/'workspace';workspace.mkdir();inputs=frozen()
        for name in('arch','src','tests','tools','compatibility'):shutil.copytree(ROOT/name,workspace/name,ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
        for name,digest in inputs.items():assert sha((workspace/name).read_bytes())==digest,name
        command=[sys.executable,'-I','-S','-B',str(workspace/'tests/test_guest_native_vfs_exec_pio_syscalls.py'),'--workspace-worker',
          '--compiler',str(args.compiler),'--kernel-compiler-dir',str(args.kernel_compiler_dir),'--capture-compiler-dir',str(args.capture_compiler_dir),
          '--qemu',args.qemu,'--output',str(out/'run')]
        if args.qemu_binary:command+=['--qemu-binary',str(args.qemu_binary.resolve())]
        process=subprocess.run(command,cwd=workspace)
        report=json.loads((out/'run/report.json').read_bytes());assert report['inputs']==inputs
        for name,digest in inputs.items():assert sha((ROOT/name).read_bytes())==digest,('live input changed',name)
        report.update(isolated_workspace=str(workspace),live_inputs_reread=True,worker_exit=process.returncode)
        (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
        assert process.returncode==0 and report['status']=='PASS'
    print(json.dumps({k:report[k]for k in('status','guest_runs','positive_raw_captures','positive_native_pio_calls','positive_pread_calls','positive_pwrite_calls')}),flush=True)

if __name__=='__main__':main()
