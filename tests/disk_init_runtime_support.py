#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""External disk-init observations and independently authored disk programs."""
from __future__ import annotations
import json,re,secrets,socket,struct,sys,time
from pathlib import Path
import ext2_vfs_disk_exec_guest_support as disk
import disk_init_activation_support as activation_owner
import disk_init_pic_observer as pic_observer
import disk_init_pmm_observer as pmm_observer
import disk_init_anon_observer as anon_observer
ROOT=disk.ROOT
sys.path.insert(0,str(ROOT/'tools'))
import build_disk_init_runtime as runtime
sha,identity,elf,write_json=disk.sha,disk.identity,disk.elf,disk.write_json
words,host,raw,unified=disk.words,disk.host,disk.raw,disk.unified
fixtures=disk.fixtures
MASK,NX=disk.MASK,disk.NX
CODE,STACK,DATA,USER_RSP=0x40000000,0x40002000,0x40004000,0x40002f40
COPY,IMAGE,DMA,CTX=0x600000,0x800000,0x5e0000,0x5f0000
LOADER_ALIAS=0x610000
USER_FRAME_NAMES=('stack','code','data0','data1','data2','data3')
IMAGE_BYTES,DATA_BYTES,ELF_MAX=4194304,16384,65536
RESULT_OFFSET,SCRATCH_OFFSET,COUNTER_OFFSET,DONE_OFFSET,HASH_OFFSET=512,14976,15200,15208,15424
PHASES={1:'memory-admission',2:'memory-admitted',3:'disk-snapshot',4:'resident-import',5:'elf-stat',
        6:'elf-read',7:'elf-admission-and-placement',8:'page-plan-and-fill',9:'initial-stack',
        10:'syscall-setup',11:'userspace',12:'native-frame-bridge',13:'returned-frame',14:'entry-returned',15:'cpu-trap',
        16:'process-exited'}

def stimulus(variant):
    rows=[dict(r) for r in disk.stimulus()]
    for row in rows:
        if row['label']=='unsupported-enosys':row['nr']=9999
    if variant=='b':
        rows[1]['rdx']=43;rows[3]['rdx']=29
    return rows

def expected_stack(entry):
    return (bytes(3904)+words(1,STACK+4032,0,0,3,CODE+64,4,56,5,2,6,4096,9,entry,0,0)
            +b'/bin/init\0'+bytes(54))

def call_fill_word(call):
    if 'fill_word' not in call:
        return int.from_bytes(bytes([call['fill']])*8,'little')
    value=call['fill_word']
    if type(value) is not int:
        raise TypeError('fill_word must be an unsigned 64-bit integer')
    if not 0<=value<=MASK:
        raise ValueError('fill_word must be an unsigned 64-bit integer')
    return value

def syscall_plan_bytes(rows):
    return b''.join(words(row['nr'],row['rdi'],row['rsi'],row['rdx'],row['r10'],call_fill_word(row)) for row in rows)

def user_program(output,frozen,variant,*,bad_magic=False,plan=None,elf_kind=2,observe_fstat=False,observe_stat_numbers=None):
    assert time.monotonic_ns()>frozen
    assert elf_kind in (2,3) and not (bad_magic and elf_kind!=2)
    output=Path(output);output.mkdir()
    rows=stimulus(variant) if plan is None else [dict(row) for row in plan]
    cycle=len(rows);assert cycle>0
    total=(66 if variant=='a' else 88) if plan is None else cycle
    selected_stat_numbers=(5,)
    if observe_stat_numbers is not None:
        selected_stat_numbers=tuple(observe_stat_numbers)
        assert selected_stat_numbers and selected_stat_numbers==tuple(sorted(set(selected_stat_numbers)))
        assert all(type(number) is int and number in (4,5,6,262) for number in selected_stat_numbers)
        observe_fstat=True
    if observe_fstat:
        assert plan is not None and RESULT_OFFSET+total*160<=8192
        assert 8192+total*144<=SCRATCH_OFFSET
    nonce,token=secrets.randbits(64),secrets.randbits(64)|1
    data=secrets.token_bytes(256)
    body=disk.USER_PROGRAM_TEMPLATE.read_text().split('user_page:\n',1)[1].split('    .fill 4096-(.-user_page),1,0xcc',1)[0]
    begin,tail=body.split('    jb user_loop\n',1)
    table=tail[tail.index('.balign 8\nuser_plan:'):]
    table=table.replace('CALL_COUNT*48',f'{cycle}*48')
    before='    movq USER_COUNTER,%rax\n    imulq $48,%rax,%rax'
    after='    movq USER_COUNTER,%rax\n    xorl %edx,%edx\n    movl $22,%ecx\n    divq %rcx\n    imulq $48,%rdx,%rax'
    after=after.replace('$22,%ecx',f'${cycle},%ecx')
    assert begin.count(before)==2
    body=begin.replace(before,after)+'    jb user_loop\n'+f'''    movabsq ${token},%rax
    movq %rax,USER_DONE
user_pause:
    pause
    jmp user_pause
user_pause_end:
'''+table
    if observe_fstat:
        # The disk program retains each successful stat in its own data pages.
        # This is observation code; the runtime never reads these records.
        stat_selection='    cmpl $5,%eax\n    jne .Lstat_observed\n'
        if selected_stat_numbers!=(5,):
            stat_selection=''.join(f'    cmpl ${number},%eax\n    je .Lstat_copy\n'
                                   for number in selected_stat_numbers[:-1])
            stat_selection+=f'    cmpl ${selected_stat_numbers[-1]},%eax\n    jne .Lstat_observed\n.Lstat_copy:\n'
        stat_pointer='    movq 16(%rdx,%rdi),%rsi\n'
        if 262 in selected_stat_numbers:
            stat_pointer=('    cmpl $262,%eax\n    jne .Lstat_pointer_rsi\n'
                          '    movq 24(%rdx,%rdi),%rsi\n    jmp .Lstat_pointer_ready\n'
                          '.Lstat_pointer_rsi:\n    movq 16(%rdx,%rdi),%rsi\n.Lstat_pointer_ready:\n')
        marker='    incq USER_COUNTER'
        assert body.count(marker)==1
        body=body.replace(marker,f'''    movq USER_COUNTER,%rdi
    imulq $48,%rdi,%rdi
    leaq user_plan(%rip),%rdx
    movl (%rdx,%rdi),%eax
{stat_selection}    cmpq $0,USER_SCRATCH+112
    jne .Lstat_observed
{stat_pointer}    movq USER_COUNTER,%rdi
    imulq $144,%rdi,%rdi
    addq ${DATA+8192},%rdi
    movl $18,%ecx
    rep movsq
.Lstat_observed:
'''+marker)
    body=body.replace('    incq USER_COUNTER',f"""    movq USER_COUNTER,%rax
    movl $COPY_BASE,%esi
    movl $512,%ecx
3:  rolq $7,%rax
    xorq (%rsi),%rax
    addq $8,%rsi
    loop 3b
    movq USER_COUNTER,%rdi
    movq %rax,{DATA+HASH_OFFSET}(,%rdi,8)
    incq USER_COUNTER""")
    (output/'syscall-plan.bin').write_bytes(syscall_plan_bytes(rows))
    source=f'''/* Independent disk program; the runtime has no completion protocol. */
.set USER_CODE,{CODE}
.set USER_DATA,{DATA}
.set USER_RESULTS,{DATA+RESULT_OFFSET}
.set USER_SCRATCH,{DATA+SCRATCH_OFFSET}
.set USER_COUNTER,{DATA+COUNTER_OFFSET}
.set USER_DONE,{DATA+DONE_OFFSET}
.set COPY_BASE,{COPY}
.set CALL_COUNT,{total}
.section .text,"ax",@progbits
.global _start,user_page,user_syscall,user_return,user_pause,user_pause_end
_start:
user_page:
    movabsq ${nonce},%rax
    movl $USER_DATA,%edi
    movl $32,%ecx
1:  rolq $7,%rax
    xorq (%rdi),%rax
    addq $8,%rdi
    loop 1b
    movq USER_DATA+256,%r8
    movq %r8,USER_DATA+288
    movq %rsp,USER_DATA+264
    movq 104(%rsp),%rsi
    movq %rsi,USER_DATA+272
    movq 40(%rsp),%rdx
    movq %rdx,USER_DATA+280
    xorq %rsi,%rax
    movq %rax,USER_DATA+256
    movabsq ${token},%rax
    movq %rax,USER_DATA+296
    movq (%rsp),%rax
    movq %rax,USER_DATA+304
    movq 8(%rsp),%rsi
    movq %rsi,USER_DATA+312
    movq (%rsi),%rax
    movq %rax,USER_DATA+320
    movzwl 8(%rsi),%eax
    movw %ax,USER_DATA+328
'''+body+'\n.section .note.GNU-stack,"",@progbits\n'
    source_path,obj,linked=output/'user.S',output/'user.o',output/'user-linked.elf'
    source_path.write_text(source);commands=[]
    fixtures.command(output,'assemble-user',['as','--64','-I',output,'-o',obj,source_path],commands)
    entry_offset=0x100 if variant=='a' else 0x180;entry=CODE+entry_offset
    fixtures.command(output,'link-user',['ld','-nostdlib','-z','noexecstack','-Ttext='+hex(entry),'--entry=_start','-o',linked,obj],commands)
    fixtures.command(output,'disassemble-user',['objdump','-dr',linked],commands)
    parsed=elf(linked.read_bytes());code=parsed['sections']['.text']['data']
    names=('_start','user_page','user_syscall','user_return','user_pause','user_pause_end')
    symbols={n:parsed['symbols'][n]['value'] for n in names}
    assert symbols['_start']==symbols['user_page']==entry and entry_offset+len(code)<=4096
    assert code[symbols['user_syscall']-entry:symbols['user_return']-entry]==b'\x0f\x05'
    assert code[symbols['user_pause']-entry:symbols['user_pause']-entry+2]==b'\xf3\x90'
    image=bytearray(4352);image[:16]=b'\x7fELF\x02\x01\x01'+bytes(9)
    struct.pack_into('<HHIQQQIHHHHHH',image,16,elf_kind,62,1,entry,64,0,0,64,56,2,0,0,0)
    struct.pack_into('<IIQQQQQQ',image,64,1,5,0,CODE,CODE,entry_offset+len(code),4096,4096)
    struct.pack_into('<IIQQQQQQ',image,120,1,6,4096,DATA,DATA,256,DATA_BYTES,4096)
    image[entry_offset:entry_offset+len(code)]=code;image[4096:]=data
    if bad_magic:image[0]=0
    assert disk.elf_oracle.reference(bytes(image))==(2 if bad_magic else 0)
    path=output/'init.elf';path.write_bytes(image)
    computed=nonce
    for word, in struct.iter_unpack('<Q',data):
        computed=((computed<<7)|(computed>>57))&MASK;computed^=word
    computed^=entry
    result=dict(path=str(path),bytes=len(image),sha256=sha(bytes(image)),variant=variant,
        entry=entry,entry_offset=entry_offset,symbols=symbols,nonce=nonce,token=token,expected_hash=computed,
        actual_syscall_goal=total,plan=rows,data_sha256=sha(data),code_sha256=sha(code),code_bytes=len(code),
        code_file_bytes=entry_offset+len(code),source=identity(source_path),object=identity(obj),linked=identity(linked),
        bad_magic=bad_magic,elf_kind=elf_kind,created_monotonic_ns=time.monotonic_ns(),frozen_monotonic_ns=frozen,
        initial_rsp=USER_RSP,initial_argc=1,initial_argv0='/bin/init',initial_argv0_address=STACK+4032,
        full_stat_records_observed=observe_fstat,stat_record_bytes=144 if observe_fstat else 0,
        stat_records_offset=8192 if observe_fstat else None,
        completion=('terminal syscall observed externally' if plan is not None else
            'user-owned pause loop observed externally; no kernel completion service'),commands=commands)
    if observe_stat_numbers is not None:result['stat_observation_numbers']=list(selected_stat_numbers)
    write_json(output/'program.json',result);return result

def make_disk(output,program,block_size,frozen,*,missing_second=False):
    fixture=disk.executable_disk(output,program,block_size,frozen)
    output=Path(output);image=Path(fixture['image']);commands=[]
    if missing_second:
        fixtures.command(output,'remove-beta',[fixtures.executable('debugfs'),'-w','-R','rm /vfs/beta.bin',image],commands)
        fixtures.command(output,'check-missing-beta',[fixtures.executable('e2fsck'),'-fn',image],commands)
        stat=fixtures.command(output,'stat-missing-beta',[fixtures.executable('debugfs'),'-R','stat /vfs/beta.bin',image],commands)
        assert b'Inode:' not in stat
        fixture['files'].pop('/vfs/beta.bin');fixture['metadata'].pop('/vfs/beta.bin')
    fixture.update(image_sha256=sha(image.read_bytes()),runtime_commands=commands,missing_second=missing_second,
        final_manifest_authority='runtime-fixture.json; earlier manifests retain their original pre-mutation identities')
    write_json(output/'runtime-fixture.json',fixture);return fixture

def expected_calls(fixture):
    program=fixture['program'];contents=[]
    for path in ('/vfs/alpha.bin','/vfs/beta.bin'):
        row=fixture['files'][path];data=Path(row['payload_path']).read_bytes()
        assert sha(data)==row['sha256'] and len(data)==row['size'];contents.append(data)
    model=host.imported_model(*contents);state=host.canonical(model);arena=bytes(4192)
    namespace=host.namespace();rip=program['symbols']['user_return'];rows=[]
    for index in range(program['actual_syscall_goal']):
        call=program['plan'][index%len(program['plan'])]
        regs=dict(raw.SEEDS,rax=call['nr'],rdi=call['rdi'],rsi=call['rsi'],rdx=call['rdx'],r10=call['r10'],rcx=rip,r11=0x202,rsp=USER_RSP)
        captured=words(*(regs[n] for n in raw.RAW_ORDER),rip,0x43,0x202,USER_RSP,0x3b)
        saved=words(*(regs[n] for n in raw.SAVED_ORDER));packet=saved+namespace
        user=bytearray(words(call_fill_word(call))*512);user[32:40]=b'alpha\0\0\0';user[64:72]=b'beta\0\0\0\0'
        value,packet,arena,after=unified.model_result(model,packet,bytes(user)+arena[4096:],state)
        returned=dict(regs,rax=value)
        registers=words(*(returned[n] for n in raw.RAW_ORDER),USER_RSP,0x202,0x43,0x3b,0x3b)
        rows.append(dict(index=index,cycle=index//22,result=value,signed_result=host.signed(value),label=call['label'],
            raw_before=captured,raw_after=captured[:112]+words(value)+captured[120:],saved=saved,
            packet=packet,arena=arena,state=after,user=arena[:4096],user_registers=registers))
        state=after
    assert len(rows)>22
    return rows

class QMP:
    """Read-only machine observations plus explicit host stop/resume/quit."""
    def __init__(self,connection,output):
        self.connection=connection;connection.settimeout(4)
        self.stream=connection.makefile('rwb',buffering=0);self.sequence=0
        self.log=Path(output).open('w');self.events=[]
        greeting=json.loads(self.stream.readline());assert 'QMP' in greeting
        self.record('greeting',greeting);self.command('qmp_capabilities')
    def record(self,kind,value):
        self.log.write(json.dumps(dict(kind=kind,monotonic_ns=time.monotonic_ns(),value=value))+'\n');self.log.flush()
    def command(self,execute,arguments=None):
        self.sequence+=1;request=dict(execute=execute,id=self.sequence)
        if arguments is not None:request['arguments']=arguments
        self.record('request',request);self.stream.write(json.dumps(request).encode()+b'\n')
        while True:
            line=self.stream.readline();assert line,'QMP connection ended'
            response=json.loads(line);self.record('response',response)
            if 'event' in response:self.events.append(response)
            if response.get('id')==self.sequence:
                assert 'return' in response,response
                return response['return']
    def human(self,text):return self.command('human-monitor-command',{'command-line':text})
    def physical(self,address,count=1):
        text=self.human(f'xp /{count}gx 0x{address:x}')
        values=[int(x,16) for line in text.splitlines() for x in re.findall(r'0x([0-9a-f]+)',line.split(':',1)[-1],re.I)]
        assert len(values)==count,(address,count,text);return values
    def dump(self,address,size,path):
        path=Path(path).resolve();assert not path.exists()
        result=self.human(f'pmemsave 0x{address:x} {size} "{path}"')
        assert path.is_file() and path.stat().st_size==size,(address,size,result)
        return dict(address=address,bytes=size,file=identity(path),monitor_response=result)
    def close(self):
        self.stream.close();self.connection.close();self.log.close()

def cpu_registers(text):
    registers={}
    for name in ('rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp','r8','r9','r10','r11','r12','r13','r14','r15','rip','cr0','cr2','cr3','cr4','efer','rfl'):
        match=re.search(r'\b'+name.upper()+r'\s*=([0-9a-f]+)',text,re.I)
        assert match,('CPU register missing',name,text);registers[name]=int(match.group(1),16)
    for name in ('cs','ss','ds','es','fs','gs'):
        match=re.search(r'\b'+name.upper()+r'\s*=([0-9a-f]+)',text,re.I)
        assert match,('selector missing',name,text);registers[name]=int(match.group(1),16)
    for name in ('cpl','hlt','smm'):
        match=re.search(r'\b'+name.upper()+r'=(\d+)',text);assert match,(name,text)
        registers[name]=int(match.group(1))
    registers.update(activation_owner.cpu_descriptor_state(text))
    return registers

def handoff(raw_low,raw_extra,request,work):
    import test_disk_boot_memory as independent
    assert len(request)==32 and len(work)==16384 and work[:32]==request
    initial_work=request+bytes(16384-32)
    result,receipt,canonical=independent.reference(raw_low,raw_extra,initial_work)
    magic,info,start,end=struct.unpack('<4Q',request)
    assert magic==0x2badb002 and len(raw_extra)==0x5df000-end
    def read(address,size):
        assert size>0
        if 0<=address and address+size<=len(raw_low):return raw_low[address:address+size]
        assert end<=address and address+size<=0x5df000,('metadata outside admitted read roots',address,size)
        return raw_extra[address-end:address-end+size]
    header=read(info,116);flags=struct.unpack_from('<I',header)[0]
    map_size,map_address=struct.unpack_from('<II',header,44)
    metadata=[dict(name='info',address=info,bytes=116,hex=header.hex()),
        dict(name='map',address=map_address,bytes=map_size,hex=read(map_address,map_size).hex())]
    modules=[]
    def string(address,name):
        bound=0xa0000 if 0x1000<=address<0xa0000 else 0x5df000
        raw_string=read(address,min(4096,bound-address));length=raw_string.index(b'\0')+1
        metadata.append(dict(name=name,address=address,bytes=length,hex=raw_string[:length].hex()))
    if flags&4:string(struct.unpack_from('<I',header,16)[0],'command-line')
    if flags&512:string(struct.unpack_from('<I',header,64)[0],'bootloader-name')
    if flags&8:
        count,table=struct.unpack_from('<II',header,20)
        if count:metadata.append(dict(name='module-table',address=table,bytes=16*count,hex=read(table,16*count).hex()))
        for index in range(count):
            first,last,text,reserved=struct.unpack('<4I',read(table+16*index,16))
            assert first<last and not reserved
            modules.append(dict(index=index,start=first,end=last,bytes=last-first,string_address=text))
            if text:string(text,'module-string-'+str(index))
    if result==0:
        compare(work[32:160],receipt,'native v2 boot receipt')
        compare(work[3800:3800+len(canonical)],canonical,'complete native canonical E820 map')
    else:compare(work[32:160],bytes(128),'unpublished receipt on refusal')
    return dict(result=result,signed_result=host.signed(result),actual_multiboot_magic=magic,
      actual_multiboot_info_pointer=info,kernel_start=start,kernel_end=end,flags=flags,
      metadata=metadata,modules=modules,receipt_sha256=sha(work[32:160]),
      request_prefix_sha256=sha(work[:32]),request_prefix_unchanged=True,
      canonical_rows=len(canonical)//24 if canonical is not None else None,
      complete_work_bytes_retained=len(work),private_scratch_whole_contents_compared=False,
      extra_window=[end,0x5df000],extra_raw_bytes_retained=len(raw_extra),
      real_loader_provenance=True,loader_authentication_claimed=False)


def page_digest(data,index):
    assert len(data)==4096
    value=index
    for word, in struct.iter_unpack('<Q',data):
        value=((value<<7)|(value>>57))&MASK;value^=word
    return value


def run_machine(output,board,ram_mib,qemu,built,fixture,*,module=None,timeout=180,readonly=False,frame_dumper=None):
    """Host-controlled stop/dump/quit; the kernel never sees observation goals."""
    import subprocess
    output=Path(output);symbols=built['physical_binding']['symbols']
    program=fixture['program'];parent,child=socket.socketpair()
    debug,hardware=output/'debug.log',output/'hardware.log'
    bus='pci.0' if board=='pc' else 'pcie.0'
    argv=[str(qemu),'-machine',board,'-accel','tcg','-cpu','qemu64','-smp','1','-m',str(ram_mib)+'M',
      '-nodefaults','-no-user-config','-display','none','-serial','none','-no-reboot',
      '-kernel',built['executable']['image']['path'],
      '-blockdev',json.dumps(dict(driver='file',filename=fixture['image'],**{'node-name':'ext2-file','read-only':readonly,'auto-read-only':False})),
      '-blockdev',json.dumps(dict(driver='raw',file='ext2-file',**{'node-name':'ext2','read-only':readonly,'auto-read-only':False})),
      '-device','virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus='+bus+',addr=4',
      '-chardev','file,id=debug,path='+str(debug),'-device','isa-debugcon,iobase=0xe9,chardev=debug',
      '-chardev','socket,id=qmp,fd='+str(child.fileno()),'-mon','chardev=qmp,mode=control',
      '-d','int','-D',str(hardware)]
    if module is not None:argv+=['-initrd',str(module)]
    record=dict(command=argv,readonly_media=readonly,image=built['executable']['image'],started_monotonic_ns=time.monotonic_ns(),
                timeout_seconds=timeout,termination_method='external QMP stop, memory observation, then QMP quit',dumps={})
    write_json(output/'launch.json',record)
    stdout=(output/'qemu.stdout').open('wb');stderr=(output/'qemu.stderr').open('wb')
    process=None;monitor=None
    try:
        process=subprocess.Popen(argv,cwd=ROOT,stdout=stdout,stderr=stderr,pass_fds=(child.fileno(),));child.close()
        monitor=QMP(parent,output/'qmp.jsonl');deadline=time.monotonic()+timeout
        stopped_reason=None;live_user_stop_retries=0;predicted_pages=None
        while time.monotonic()<deadline:
            assert process.poll() is None,('QEMU ended before external observation',process.returncode)
            state=monitor.physical(symbols['runtime_state'],32)
            if state[15]:stopped_reason='runtime-fail-stop'
            elif state[2]==16:stopped_reason='process-exited'
            elif state[13]:
                if predicted_pages is None:predicted_pages=predict_live_user_pages(monitor,symbols,output)
                if monitor.physical(data_word_address(predicted_pages,DONE_OFFSET))[0]==program['token']:
                    assert monitor.physical(data_word_address(predicted_pages,COUNTER_OFFSET))[0]==program['actual_syscall_goal']
                    stopped_reason='user-owned-pause-loop'
            if stopped_reason:
                monitor.command('stop');text=monitor.human('info registers')
                # Preserve the exact QMP/HMP string before any parser can fail.
                # write_bytes retains CRLF; the QMP log also retains the reply.
                snapshot=output/'cpu-registers.txt';snapshot.write_bytes(text.encode('utf-8'))
                record['cpu_registers_snapshot']=identity(snapshot)
                registers=cpu_registers(text)
                live_user_in_kernel=stopped_reason=='user-owned-pause-loop' and registers['cpl']!=3
                if live_user_in_kernel:live_user_stop_retries+=1
                if registers['smm'] or live_user_in_kernel or (stopped_reason in ('runtime-fail-stop','process-exited') and not registers['hlt']):
                    monitor.command('cont');stopped_reason=None
                else:break
            time.sleep(0.05)
        assert stopped_reason,'external observation timeout'
        assert monitor.command('query-status')['running'] is False
        pic_snapshot=output/'pic-registers.txt'
        pic_snapshot.write_bytes(monitor.human('info pic').encode('utf-8'))
        record['pic_registers_snapshot']=identity(pic_snapshot)
        record.update(stopped_reason=stopped_reason,cpu=registers,stopped_monotonic_ns=time.monotonic_ns(),
                      live_user_observed_at_cpl3=stopped_reason=='user-owned-pause-loop',
                      live_user_stop_retries=live_user_stop_retries)
        ranges=[('low-memory',0,1048576),('kernel-memory',symbols['__kernel_start'],symbols['__kernel_end']-symbols['__kernel_start']),
                ('extra-metadata',symbols['__kernel_end'],0x5df000-symbols['__kernel_end']),
                ('dma-reservation',0x5df000,0xb000),('context-reservation',0x5ef000,0x2000)]
        if ram_mib*1048576>=0xc01000:ranges.append(('snapshot-reservation',0x7ff000,0x402000))
        else:ranges.append(('snapshot-left-page',0x7ff000,4096))
        for name,address,size in ranges:record['dumps'][name]=monitor.dump(address,size,output/(name+'.bin'))
        (dump_allocated_user_memory if frame_dumper is None else frame_dumper)(monitor,record,symbols,output)
        low=Path(record['dumps']['low-memory']['file']['path']).read_bytes()
        info=struct.unpack_from('<Q',Path(record['dumps']['kernel-memory']['file']['path']).read_bytes(),symbols['boot_request']-symbols['__kernel_start']+8)[0]
        flags=struct.unpack_from('<I',low,info)[0]
        if flags&8:
            count,table=struct.unpack_from('<II',low,info+20)
            extra=Path(record['dumps']['extra-metadata']['file']['path']).read_bytes()
            for index in range(count):
                address=table+16*index
                if address+16<=len(low):entry=low[address:address+16]
                else:
                    offset=address-symbols['__kernel_end'];assert 0<=offset and offset+16<=len(extra)
                    entry=extra[offset:offset+16]
                start,end=struct.unpack_from('<II',entry)
                record['dumps']['module-'+str(index)]=monitor.dump(start,end-start,output/('module-'+str(index)+'.bin'))
        monitor.command('quit');process.wait(timeout=10)
        assert process.returncode==0
        record.update(returncode=process.returncode,finished_monotonic_ns=time.monotonic_ns())
    except BaseException as error:
        record['error']=repr(error)
        if process is not None and process.poll() is None:
            try:
                if monitor is not None:monitor.command('quit')
                process.wait(timeout=5)
            except BaseException:process.kill();process.wait(timeout=5)
        raise
    finally:
        if monitor is not None:monitor.close()
        else:parent.close();child.close()
        stdout.close();stderr.close();write_json(output/'machine.json',record)
    return record


def predict_live_user_pages(monitor,symbols,output):
    """Read immutable admitted boot inputs before polling dynamic user data."""
    directory=Path(output)/'user-memory-prediction';directory.mkdir()
    roots={}
    for name,address,size in (('low-memory',0,1048576),
            ('extra-metadata',symbols['__kernel_end'],0x5df000-symbols['__kernel_end']),
            ('boot-request',symbols['boot_request'],32),('boot-work',symbols['boot_work'],16384)):
        roots[name]=monitor.dump(address,size,directory/(name+'.bin'))
    read=lambda name:Path(roots[name]['file']['path']).read_bytes()
    pages=pmm_observer.predict_user_pages(read('low-memory'),read('extra-metadata'),
        read('boot-request'),read('boot-work'),symbols)
    write_json(directory/'prediction.json',dict(physical_pages=pages,inputs=roots,
        from_actual_loader_records_and_independent_allocator=True,from_native_claim_receipt=False,
        physical_frame_contents_used_for_prediction=False))
    return pages


def data_word_address(physical_pages,offset):
    assert len(physical_pages)==6 and 0<=offset<=DATA_BYTES-8 and offset%4096<=4088
    return physical_pages[2+offset//4096]+offset%4096


def dump_allocated_user_memory(monitor,machine,symbols,output):
    """Dump six pages predicted from loader data, never native pointers."""
    memory=Path(machine['dumps']['kernel-memory']['file']['path']).read_bytes()
    start=symbols['__kernel_start']
    def get(name,size):
        offset=symbols[name]-start
        assert 0<=offset and offset+size<=len(memory)
        return memory[offset:offset+size]
    low=Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra=Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    proof=handoff(low,extra,get('boot_request',32),get('boot_work',16384))
    pmm=pmm_observer.observe_pmm(get,symbols,low,extra,proof['result']==0)
    pages=pmm['physical_pages']
    if pages is not None:
        for name,physical in zip(USER_FRAME_NAMES,pages,strict=True):
            label='allocated-user-'+name
            machine['dumps'][label]=monitor.dump(physical,4096,Path(output)/(label+'.bin'))
    machine['user_memory_dump_prediction']=dict(physical_pages=pages,bytes=24576 if pages is not None else 0,
        from_actual_loader_records_and_independent_allocator=True,from_native_claim_receipt=False)
    return pmm


def read_user_frames(machine,pmm):
    """Return explicit observed buffers; the linker symbol table stays intact."""
    pages=pmm['physical_pages'];frames={}
    if pages is None:
        assert all('allocated-user-'+name not in machine['dumps'] for name in USER_FRAME_NAMES)
        return frames
    assert len(pages)==6 and len(set(pages))==6
    for name,physical in zip(USER_FRAME_NAMES,pages,strict=True):
        row=machine['dumps']['allocated-user-'+name]
        assert row['address']==physical and row['bytes']==4096
        payload=Path(row['file']['path']).read_bytes()
        assert len(payload)==4096 and sha(payload)==row['file']['sha256']
        frames[name]=payload
    return frames


def observe_allocated_user_memory(machine,pmm,*,expected_stack=None,expected_code=None,expected_data=None):
    """Compare each frame only after its native initializer has executed."""
    frames=read_user_frames(machine,pmm)
    expected={'stack':expected_stack,'code':expected_code}
    if expected_data is not None:assert len(expected_data)==DATA_BYTES
    expected.update({f'data{i}':None if expected_data is None else expected_data[i*4096:(i+1)*4096] for i in range(4)})
    if not frames:
        assert all(value is None for value in expected.values())
        return dict(status='PASS',allocated=False,physical_pages=None,bytes_observed=0,bytes_compared=0,
            initialized_pages=[],opaque_pages=[],claim_retained=False)
    observations=[]
    for name,physical in zip(USER_FRAME_NAMES,pmm['physical_pages'],strict=True):
        wanted=expected[name]
        if wanted is not None:
            assert len(wanted)==4096
            compare(frames[name],wanted,'complete independently allocated '+name+' frame')
        observations.append(dict(name=name,physical=physical,sha256=sha(frames[name]),
            bytes_observed=4096,bytes_compared=4096 if wanted is not None else 0,
            initialized=wanted is not None,contents_opaque_before_initialization=wanted is None))
    return dict(status='PASS',allocated=True,physical_pages=pmm['physical_pages'],pages=observations,
        bytes_observed=24576,bytes_compared=sum(row['bytes_compared'] for row in observations),
        initialized_pages=[row['name'] for row in observations if row['initialized']],
        opaque_pages=[row['name'] for row in observations if not row['initialized']],
        physical_addresses_predicted_independently=True,claim_retained=True)


def page_tables(data,symbols,binding,admitted,*,physical_pages=None,loader_alias_retired=False,anonymous=None):
    assert type(loader_alias_retired) is bool and (admitted or not loader_alias_retired)
    if admitted:
        assert isinstance(physical_pages,(list,tuple)) and len(physical_pages)==6 and len(set(physical_pages))==6
        assert all(type(page) is int and pmm_observer.LOW<=page<pmm_observer.HIGH and page%4096==0 for page in physical_pages)
    else:assert physical_pages is None
    actual=struct.unpack('<3072Q',data);expected=[0]*3072
    names=('pml4','pdpt','kernel_pd','copy_pt','user_pd','user_pt')
    assert all(symbols[name]==symbols['pml4']+index*4096 for index,name in enumerate(names))
    expected[0]=symbols['pdpt']|7;expected[256]=symbols['pdpt']|3
    expected[512]=symbols['kernel_pd']|7
    for i in range(512):expected[1024+i]=(i<<21)|0x83
    if admitted:
        expected[513]=symbols['user_pd']|7;expected[1027]=symbols['copy_pt']|7
        expected[1536]=symbols['user_first']|NX|7;expected[1537]=symbols['user_second']|NX|7
        expected[2047]=0x7ff000|NX|3;expected[2048]=symbols['user_pt']|7
        if anonymous and anonymous['initialized']:expected[2049]=anonymous['active_table_address']|7
        expected[2560]=physical_pages[1]|5;expected[2562]=physical_pages[0]|NX|7
        for i in range(4):expected[2564+i]=physical_pages[2+i]|NX|7
        if not loader_alias_retired:
            for i in range(5):expected[1552+i]=physical_pages[1+i]|NX|3
    # Hardware may set A only in present nonleaves, and A/D in present
    # huge-page or PTE leaves. In particular, no bits of an absent entry are
    # ignored: a blanket ~0x60 would hide writes into unpublished tables.
    masks=[]
    for index,value in enumerate(expected):
        leaf=(1024<=index<1536 and bool(value&128)) or 1536<=index<2048 or 2560<=index<3072
        mask=(0x60 if leaf else 0x20) if value&1 else 0
        masks.append(mask)
        assert actual[index]&~mask==value,('page table entry',index,actual[index],value,mask)
    tables={symbols[name]:actual[i*512:(i+1)*512] for i,name in enumerate(names)}
    if anonymous:tables.update(anonymous['actual_table_words'])
    def translate(address):
        pointer=symbols['pml4'];user=True;write=True;nx=False
        for level,shift in enumerate((39,30,21,12)):
            entry=tables[pointer][(address>>shift)&511]
            if not entry&1:return None
            user=user and bool(entry&4);write=write and bool(entry&2);nx=nx or bool(entry&NX)
            if level==2 and entry&128:
                physical=(entry&0x000fffffffe00000)+(address&0x1fffff);break
            pointer=entry&0x000ffffffffff000
        else:physical=pointer+(address&4095)
        return dict(virtual=address,physical=physical,user=user,writable=write,executable=not nx)
    user_regions=[]
    if admitted:
        user_regions=[('code',CODE,physical_pages[1],False,True),('stack',STACK,physical_pages[0],True,False)]
        user_regions += [('data-'+str(i),DATA+i*4096,physical_pages[2+i],True,False) for i in range(4)]
        user_regions += [('copy',COPY,symbols['user_first'],True,False),('copy-neighbour',COPY+4096,symbols['user_second'],True,False)]
        if anonymous and anonymous['initialized']:
            user_regions += [('anonymous-'+str(i),0x40200000+i*4096,pa,True,False) for i,pa in enumerate(anonymous['book_frames']) if pa]
    mappings={}
    for name,va,pa,write,execute in user_regions:
        value=translate(va);assert value==dict(virtual=va,physical=pa,user=True,writable=write,executable=execute)
        assert translate(va+4095)==dict(virtual=va+4095,physical=pa+4095,user=True,writable=write,executable=execute)
        mappings[name]=value
    assert len({v['physical'] for v in mappings.values()})==len(mappings)
    assert translate(CODE+4096) is None and translate(STACK+4096) is None
    if admitted:
        assert translate(DATA+DATA_BYTES) is None and translate(COPY+8192) is None
    else:
        assert not any(actual[1536:]) and actual[513]==0
        assert translate(CODE) is None and translate(STACK) is None and translate(DATA) is None
        for address in (COPY,COPY+4096):
            assert translate(address)==dict(virtual=address,physical=address,user=False,writable=True,executable=True)
    private_pages=[]
    for region in binding['ownership_reservations']:
        for address in range(region['start'],region['end'],4096):
            value=translate(address);assert value and value['physical']==address and not value['user']
            private_pages.append(value)
    device_endpoints={}
    for name,address in (('first',CTX),('last',CTX+255)):
        value=translate(address)
        assert value and value['physical']==address and not value['user'] and value['writable']
        device_endpoints[name]=value
    loader_mappings=[];high_loader_mappings=[];retired_aliases=[];user_identity=[]
    if admitted:
        for index,physical in enumerate(physical_pages[1:]):
            virtual=LOADER_ALIAS+index*4096
            high_virtual=0xffff800000000000+virtual
            if loader_alias_retired:
                for address in (virtual,virtual+4095,high_virtual,high_virtual+4095):
                    assert translate(address) is None,('retired loader alias still present',address)
                retired_aliases.append(dict(virtual=virtual,high_virtual=high_virtual,physical_owner_retained=physical))
            else:
                mapped=dict(virtual=virtual,physical=physical,user=False,writable=True,executable=False)
                assert translate(virtual)==mapped
                assert translate(virtual+4095)==dict(mapped,virtual=virtual+4095,physical=physical+4095)
                loader_mappings.append(mapped)
                high_mapped=dict(mapped,virtual=high_virtual)
                assert translate(high_virtual)==high_mapped
                assert translate(high_virtual+4095)==dict(high_mapped,virtual=high_virtual+4095,physical=physical+4095)
                high_loader_mappings.append(high_mapped)
        assert translate(LOADER_ALIAS-4096) is None and translate(LOADER_ALIAS+20480) is None
        for physical in physical_pages:
            mapped=dict(virtual=physical,physical=physical,user=False,writable=True,executable=True)
            assert translate(physical)==mapped
            user_identity.append(mapped)
    high=translate(0xffff800000000000+symbols['native_syscall_capture'])
    assert high['physical']==symbols['native_syscall_capture'] and not high['user']
    accessed=[i for i,value in enumerate(actual) if value&0x20]
    dirty=[i for i,value in enumerate(actual) if value&0x40]
    assert all(masks[i]&0x20 for i in accessed) and all(masks[i]==0x60 for i in dirty)
    return dict(all3072_entries_compared=True,only_hardware_access_dirty_bits_masked=True,user_mappings=mappings,
        hardware_ad_masks=dict(present_nonleaf=0x20,present_huge_or_pte_leaf=0x60,absent=0),
        observed_accessed_entries=accessed,observed_dirty_leaf_entries=dirty,
        observed_nonleaf_accessed_entries=[i for i in accessed if masks[i]==0x20],
        absent_entry_bits_compared_exactly=True,nonleaf_dirty_bits_rejected=True,
        all_user_tables_unpublished_on_memory_refusal=not admitted,
        private_identity_pages=private_pages,high_capture_alias=high,distinct_user_backings=True,
        device_context_identity_endpoints=device_endpoints,
        device_context_ram_authority_requires_native_admission=True,
        allocated_user_supervisor_identity_aliases=user_identity,supervisor_loader_mappings=loader_mappings,
        high_supervisor_loader_mappings=high_loader_mappings,retired_loader_aliases=retired_aliases,
        loader_aliases_retired=loader_alias_retired,retired_loader_leaf_words=5 if loader_alias_retired else 0,
        loader_alias_supervisor_writable_nonexecutable=bool(admitted and not loader_alias_retired),
        loader_alias_bytes=20480 if admitted and not loader_alias_retired else 0,
        low_and_high_loader_mirrors_absent=loader_alias_retired,
        two_unmapped_user_guard_pages=True,copy_alias_installed_after_admission=bool(admitted),sha256=sha(data))


def observe_paging(get,symbols,binding,admitted,cpu,*,physical_pages=None,claim_receipt=None,loader_alias_retired=False,anonymous_initialized=None,anonymous_expected=None):
    """Compare the actual native publication request, receipt and live CR3."""
    if admitted:
        assert isinstance(physical_pages,(list,tuple)) and len(physical_pages)==6
        assert isinstance(claim_receipt,bytes) and len(claim_receipt)==256
        claimed=struct.unpack('<32Q',claim_receipt)
        assert claimed[:4]==(int.from_bytes(b'HKUSR001','little'),1,6,4096)
        assert claimed[12:16]==(STACK,CODE,DATA,LOADER_ALIAS) and claimed[16:22]==tuple(physical_pages)
    else:
        assert physical_pages is None and claim_receipt in (None,bytes(256))
        claim_receipt=bytes(256)
    request=words(3,symbols['__kernel_start'],symbols['__kernel_end'],symbols['pml4'],
                  0,0,0,symbols['user_first'])+claim_receipt
    actual_request=get('paging_request',320);actual_receipt=get('paging_receipt',32)
    compare(actual_request,request,'complete paging header plus independent real claim receipt')
    receipt=words(1,symbols['pml4'],17,1) if admitted else bytes(32)
    compare(actual_receipt,receipt,'complete native paging receipt after memory admission')
    diagnostics=struct.unpack('<32Q',get('runtime_state',256))
    assert (diagnostics[30],diagnostics[31])==(int(admitted),0),'native paging invocation and status'
    assert cpu['cr3']==symbols['pml4'],('exact active CR3',cpu['cr3'],symbols['pml4'])
    anonymous=None
    if 'anon_context' in symbols:
        if anonymous_initialized is None:anonymous_initialized=loader_alias_retired
        assert not anonymous_initialized or (admitted and loader_alias_retired)
        anonymous=anon_observer.observe(get,symbols,anonymous_initialized,expected=anonymous_expected)
    mapping=page_tables(get('pml4',24576),symbols,binding,admitted,physical_pages=physical_pages,loader_alias_retired=loader_alias_retired,anonymous=anonymous)
    return mapping,dict(request_sha256=sha(actual_request),receipt_sha256=sha(actual_receipt),
        request_words=list(struct.unpack('<40Q',actual_request)),receipt_words=list(struct.unpack('<4Q',actual_receipt)),
        request_bytes_compared=320,receipt_bytes_compared=32,static_header_bytes_compared=64,
        appended_claim_bytes_compared=256,static_user_backing_header_slots_zero=True,
        physical_pages=physical_pages,user_backings_derived_from_independent_claim=True,
        native_calls=diagnostics[30],native_status=diagnostics[31],anonymous_memory=anonymous,
        published_entry_words=17 if admitted else 0,publication_suppressed_on_memory_refusal=not admitted,
        original_publication_receipt_retained_after_loader_alias_retirement=loader_alias_retired,
        actual_cr3=cpu['cr3'],expected_cr3=symbols['pml4'],exact_cr3_compared=True)



def observe_loader_alias_retire(get,symbols,cpu,*,calls=0,status=0,retired=False):
    """Compare an externally specified lifetime stage and the actual receipt.

    Final CR3 equality does not measure a write instruction or cached TLB
    state. Native text/call binding supplies the same-root reload evidence;
    the separate page-table observer checks exact low/high alias absence.
    """
    assert (calls,status,retired) in ((0,0,False),(1,0,True),(1,6,False),(2,17,True))
    expected_state=words(calls,status)
    state=get('loader_alias_retire_state',16)
    compare(state,expected_state,'complete native loader alias retirement call state')
    expected_receipt=words(int.from_bytes(b'HKLDR001','little'),1,symbols['pml4'],
        LOADER_ALIAS,5,symbols['pml4'],symbols['pml4'],0) if retired else bytes(64)
    receipt=get('loader_alias_retire_receipt',64)
    compare(receipt,expected_receipt,'complete native loader alias retirement receipt')
    roots=(('paging_request',320),('pml4',24576),('loader_alias_retire_receipt',64),
        ('loader_alias_retire_state',16))
    for index,(name,size) in enumerate(roots):
        address=symbols[name]
        assert symbols['__kernel_start']<=address and address+size<=symbols['__kernel_end']
        for other,extent in roots[index+1:]:
            assert address+size<=symbols[other] or symbols[other]+extent<=address
    assert cpu['cr3']==symbols['pml4']
    return dict(status='PASS',native_calls=calls,native_status=status,retired=retired,
        native_successes=int(retired),native_refusals=int(status!=0),
        state_bytes_compared=16,receipt_bytes_compared=64,state_sha256=sha(state),receipt_sha256=sha(receipt),
        receipt_words=list(struct.unpack('<8Q',receipt)),retired_leaf_indices=list(range(1552,1557)) if retired else [],
        expected_root=symbols['pml4'],actual_root=cpu['cr3'],same_root=retired,
        call_suppressed_before_successful_elf_fill=calls==0,
        occupied_receipt_replay_refused=(calls,status)==(2,17),
        runtime_cr3_write_instruction_count_measured=False,tlb_cached_state_directly_observed=False,
        page_free_or_smp_shootdown_qualified=False)


def observe_cr3_reload(get,symbols,admitted,cpu):
    """Check the native-call result separately from page publication.

    The final root alone cannot prove a same-root write happened. Complete
    native text/call binding and the separate stale-translation guest fixture
    qualify that operation; this observer checks the actual runtime boundary.
    """
    state=get('paging_reload_state',16)
    compare(state,words(int(admitted),0),'native CR3 reload invocation and full-u64 status')
    assert cpu['cr3']==symbols['pml4'],('native reload active root',cpu['cr3'],symbols['pml4'])
    calls,status=struct.unpack('<2Q',state)
    return dict(status='PASS',native_calls=calls,native_status=status,
                state_bytes_compared=16,state_sha256=sha(state),
                expected_root=symbols['pml4'],candidate_root=symbols['pml4'],
                actual_root=cpu['cr3'],physical_bits=32,same_root=True,
                call_suppressed_on_memory_refusal=not admitted,
                runtime_cr3_write_instruction_count_measured=False,
                general_mapping_update_or_smp_claimed=False)


def observe_pic_mask(get,symbols,admitted,machine):
    """Join actual native-call state with independent hardware IMR readback."""
    state=get('pic_mask_state',16)
    compare(state,words(int(admitted),0),'native PIC mask invocation and full-u64 result')
    row=machine['pic_registers_snapshot']
    assert identity(row['path'])==row
    snapshot=Path(row['path']).read_bytes().decode('utf-8')
    timer_start=struct.unpack('<2Q',get('timer_start_state',16))
    timer_version=struct.unpack('<Q',get('irq_state',8))[0]
    assert timer_start in ((0,0),(1,0)),'complete timer-start call state at an observation boundary'
    timer_started=timer_start==(1,0)
    assert timer_version==int(timer_started),'timer call receipt and initialized IRQ state must agree'
    assert admitted or not timer_started,'timer cannot precede memory admission'
    hardware=pic_observer.observe_pic(snapshot,timer_started=timer_started) if admitted else None
    calls,status=struct.unpack('<2Q',state)
    return dict(status='PASS',native_calls=calls,native_status=status,
                state_bytes_compared=16,state_sha256=sha(state),
                raw_hardware_snapshot=row,hardware_readback=hardware,
                timer_started=timer_started,timer_start_state_words=list(timer_start),
                timer_state_version=timer_version,
                call_suppressed_on_memory_refusal=not admitted,
                pending_irq_state_frozen_or_qualified=False)


def observe_timer(get,symbols,started,*,cpu=None,require_ticks=False):
    """Compare timer ownership and its last raw frame at a stable boundary.

    The raw copy is compared with the separate IRQ stack, not with a kernel
    expectation. A test requiring delivery must additionally compare the
    complete frame against independent QEMU interrupt records.
    """
    assert type(started) is bool and type(require_ticks) is bool
    assert not require_ticks or started
    call_state=get('timer_start_state',16)
    compare(call_state,words(int(started),0),'native timer-start call and full-u64 result')
    state=get('irq_state',256);observed=struct.unpack('<32Q',state)
    assert symbols['irq_state']%16==0 and symbols['irq_top']-symbols['irq_stack']==262144
    assert symbols['fault_top']-symbols['fault_stack']==16384
    for other,size in (('fault_stack',16384),('syscall_stack',262144),('user_context',192),('irq_state',256)):
        assert symbols['irq_top']<=symbols[other] or symbols[other]+size<=symbols['irq_stack'],('private IRQ stack',other)
    raw_frame=state[96:]
    raw_stack=get('irq_stack',262144)[-160:]
    if started:
        ticks=observed[1]
        assert ticks<MASK,'timer count must not wrap'
        expected=words(1,ticks,int(ticks>0),0,ticks+1,0,symbols['gs_descriptor'],
                       symbols['irq_top']-160,11932,0,0,0)+raw_frame
        compare(state,expected,'complete native timer state including all reserved words')
        if cpu is not None:
            assert cpu['cpl']==3 or (cpu['cpl']==0 and cpu['hlt']==1),'timer observation must not stop inside an active IRQ'
        if ticks:
            saved=observed[12:]
            assert (saved[16],saved[19])==(0x43,0x3b),'timer frame came from the admitted user selectors'
            assert CODE<=saved[15]<CODE+4096,'timer return RIP belongs to the admitted disk code page'
            assert STACK<=saved[18]<=STACK+4096,'timer return RSP belongs to the admitted user stack'
            assert saved[17]&0x202==0x202,'timer raw frame retains the enabled user IF and reserved bit'
        else:compare(raw_frame,bytes(160),'no raw IRQ frame before first delivery')
    else:
        ticks=0
        compare(state,bytes(256),'timer state unpublished before timer start')
        compare(get('irq_stack',262144),bytes(262144),'private IRQ stack untouched before timer start')
    compare(raw_stack,raw_frame,'complete retained IRQ frame and native recorded copy')
    assert not require_ticks or ticks>0,'at least one actual timer callback is required'
    return dict(status='PASS',timer_started=started,native_start_calls=int(started),native_start_status=0,
                start_state_bytes_compared=16,start_state_sha256=sha(call_state),
                state_bytes_compared=256,state_words=list(observed),state_sha256=sha(state),
                ticks=ticks,arms=observed[4],pit_divisor=11932 if started else None,
                master_isr_before_eoi=observed[2],master_isr_after_eoi=observed[3],
                last_user_gs_base=observed[10],all_reserved_words_compared=True,
                descriptor_pointer=symbols['gs_descriptor'] if started else None,
                raw_frame_pointer=symbols['irq_top']-160 if started else None,
                raw_frame_hex=raw_frame.hex(),raw_frame_sha256=sha(raw_frame),
                retained_raw_frame_bytes_compared=160,irq_stack_bytes=262144,
                irq_stack_disjoint_from_syscall_fault_context_state=True,
                independent_hardware_frame_compared=False,irq_stack_observation_is_syscall_evidence=False,
                full_linux_timer_or_scheduling_qualified=False)


def observe_stop_report(get,called):
    """Observe the native reporting call independently of captured debug bytes."""
    state=get('stop_report_state',16)
    compare(state,words(int(called),0),'native stop reporter call and full-u64 result')
    return dict(status='PASS',native_calls=int(called),native_status=0,
                state_bytes_compared=16,state_sha256=sha(state),
                debug_output_compared_separately=True)


def compare(actual,expected,label):
    assert actual==expected,(label,len(actual),len(expected),next((i for i,(a,b) in enumerate(zip(actual,expected)) if a!=b),None))


def observe_descriptors(get,symbols,entered):
    targets=[symbols['native_disk_init_irq_user'] if i==32 else symbols['trap_'+str(i)] for i in range(256)]
    request=words(2,symbols['__kernel_start'],symbols['__kernel_end'],symbols['gdt'],
                  symbols['idt'],symbols['tss'],symbols['fault_stack'],symbols['fault_top'],
                  symbols['irq_stack'],symbols['irq_top'],*targets)
    compare(get('descriptor_request',2128),request,'complete immutable native descriptor request')
    compare(get('descriptor_state',16),words(1,0),'native descriptor invocation and status')
    assert symbols['descriptor_state']==symbols['idt']+4200
    assert symbols['descriptor_state_reserved']==symbols['user_context']+1200
    compare(get('descriptor_state_reserved',16),bytes(16),'preserved former descriptor observation slot')
    tss=bytearray(104);struct.pack_into('<Q',tss,4,symbols['irq_top']);struct.pack_into('<Q',tss,36,symbols['fault_top']);struct.pack_into('<H',tss,102,104)
    compare(get('tss',104),tss,'complete TSS')
    gdt=[0,0x00af9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff,0,0,0,0x00cff2000000ffff,0x00affa000000ffff]
    base=symbols['tss'];gdt[4]=103|(base&0xffffff)<<16|0x8b<<40|((base>>24)&255)<<56;gdt[5]=base>>32
    observed=list(struct.unpack('<9Q',get('gdt',72)))
    for i in ((1,2,3,7,8) if entered else (1,2,3)):observed[i]&=~(1<<40)
    compare(words(*observed),words(*gdt),'GDT, hardware accessed bits masked; busy TSS descriptor exact')
    idt=bytearray()
    for index in range(256):
        address=targets[index]
        idt+=struct.pack('<HHBBHII',address&65535,0x18,0 if index==32 else 1,0x8e,(address>>16)&65535,address>>32,0)
    compare(get('idt',4096),idt,'all kernel-only IDT gates')
    compare(get('fault_record',256),bytes(256),'no CPU trap record')
    return dict(all256_gates_checked=True,no_user_completion_gate=True,tss_and_gdt_checked=True,
                native_calls=1,native_status=0,request_bytes_compared=2128,
                irq_vector=32,irq_gate_ist=0,irq_gate_direct_native_target=targets[32],
                tss_rsp0=symbols['irq_top'],fault_gates_ist=1,tss_ist1=symbols['fault_top'],
                request_sha256=sha(request),complete_table_bytes_compared=4272,
                descriptor_observation_bytes_compared=16,preserved_reserved_bytes_compared=16,
                descriptor_observation_address_relocated=True)


def observe_activation(get,symbols,cpu):
    """Join exact native call diagnostics with actual CPU table readback."""
    state=get('activation_state',32)
    compare(state,words(1,0,1,0),'native IDTR and TR activation calls and results')
    assert symbols['idt_ptr']%16==0,'native IDTR operand alignment'
    idtr=get('idt_ptr',10);gdtr=get('gdt_ptr',10)
    compare(idtr,struct.pack('<HQ',4095,symbols['idt']),'complete immutable IDTR operand')
    compare(gdtr,struct.pack('<HQ',71,symbols['gdt']),'complete immutable GDTR operand')
    hardware=activation_owner.observe_cpu_tables(cpu,symbols)
    calls=struct.unpack('<4Q',state)
    return dict(status='PASS',native_idt_calls=calls[0],native_idt_status=calls[1],
                native_tss_calls=calls[2],native_tss_status=calls[3],
                state_words=list(calls),state_hex=state.hex(),state_sha256=sha(state),
                state_bytes_compared=32,descriptor_operand_bytes_compared=20,
                idtr_operand_hex=idtr.hex(),gdtr_operand_hex=gdtr.hex(),
                hardware_readback=hardware)


def observe_user_context(get,symbols,program,loaded,*,metadata_admitted=None):
    """Compare the complete request, startup inputs and native context root."""
    if metadata_admitted is None:metadata_admitted=loaded
    assert not loaded or metadata_admitted
    assert symbols['user_context']%16==0
    assert symbols['gs_descriptor']==symbols['user_context']
    assert symbols['initial_frame']==symbols['user_context']+32
    assert symbols['user_context_end']==symbols['user_context']+192
    assert symbols['load_reply']==symbols['startup']
    assert symbols['stack_request']==symbols['startup']+32
    assert symbols['stack_receipt']==symbols['startup']+72
    assert symbols['startup_end']==symbols['startup']+88
    request=get('user_context_request',80)
    expected_request=words(2,symbols['__kernel_start'],symbols['__kernel_end'],
                           symbols['syscall_callback'],symbols['syscall_stack'],
                           symbols['syscall_top'],symbols['user_context'],0,
                           symbols['native_disk_init_timer_irq'],symbols['irq_state'])
    compare(request,expected_request,'complete immutable native user-context request')
    # Generic ELF metadata may precede a fixed-layout refusal. Only complete
    # page and stack admission permits the context publisher to be invoked.
    metadata=words(program['entry'],64,56,2) if metadata_admitted else bytes(32)
    stack_request=words(STACK,program['entry'],CODE+64,56,2) if loaded else bytes(40)
    stack_receipt=words(USER_RSP,192) if loaded else bytes(16)
    startup=get('startup',88)
    compare(startup,metadata+stack_request+stack_receipt,'complete native user-context startup inputs')
    context=get('user_context',192)
    expected_context=(words(symbols['syscall_callback'],symbols['syscall_top'],
                            symbols['native_disk_init_timer_irq'],symbols['irq_state'])+bytes(120)
                      +words(program['entry'],0x43,0x202,USER_RSP,0x3b)) if loaded else bytes(192)
    compare(context,expected_context,'complete native GS descriptor and initial user frame')
    state=get('user_context_state',16)
    compare(state,words(int(loaded),0),'native user-context invocation and status')
    calls=struct.unpack('<2Q',state)
    return dict(status='PASS',native_calls=calls[0],native_status=calls[1],
                request_bytes_compared=80,startup_bytes_compared=88,context_bytes_compared=192,
                state_bytes_compared=16,initial_general_register_bytes_compared=120,
                request_words=list(struct.unpack('<10Q',request)),request_hex=request.hex(),
                startup_words=list(struct.unpack('<11Q',startup)),startup_hex=startup.hex(),
                context_words=list(struct.unpack('<24Q',context)),context_hex=context.hex(),
                state_words=list(calls),state_hex=state.hex(),
                request_sha256=sha(request),startup_sha256=sha(startup),
                context_sha256=sha(context),state_sha256=sha(state),
                complete_context_published=bool(loaded),
                context_and_call_state_zero_before_publication=not loaded,
                generic_elf_metadata_admitted=bool(metadata_admitted),
                syscall_descriptor_prefix_bytes_compared=16,irq_descriptor_suffix_bytes_compared=16,
                startup_regions_adjacent=True,context_regions_adjacent=True)


def observe_elf_pages(get,program,loaded):
    """Compare complete coordinator state independently from its HIA code."""
    expected=bytes(488)
    if loaded:
        selectors=words(0,0,1,0,1,1,1,2,1,3)
        plans=words(0,program['code_file_bytes'],4096,0,0)+b''.join(
            words(4096,256,DATA_BYTES,0,i) for i in range(4))
        expected=selectors+plans+bytes(40)+(b'\xa5'+bytes(15))*5+bytes(40)+words(1,3,5,5,5,0)
    compare(get('elf_page_work',488),expected,'complete native ELF page coordinator work')
    compare(get('elf_pages_state',16),words(int(loaded),0),'native ELF page call and result')
    return dict(native_calls=int(loaded),native_status=0,complete_work_bytes_compared=488,
                work_sha256=sha(expected),plans_reported=5 if loaded else 0,
                fills_reported=5 if loaded else 0,internal_calls_directly_observed=False)


def observe_exec_fetch(get,fixture,kind,attempted):
    """Compare all private acquisition bytes, independently of the HIA author."""
    wanted=bytearray(256)
    if attempted:
        missing=kind=='missing-init'
        phase=5 if missing or kind=='oversize-init' else 6
        calls=1 if phase==5 else 2
        stat_result=(-2)&MASK if missing else 48
        size=0 if missing else fixture['metadata']['/bin/init'][2]
        read_result=0 if calls==1 else ((-21)&MASK if kind=='directory-init' else (-5)&MASK if kind=='bad-read-block' else size)
        diagnostic=(((-2)&MASK) if missing else ((-27)&MASK) if kind=='oversize-init' else
            ((-21)&MASK) if kind=='directory-init' else ((-5)&MASK) if kind=='bad-read-block' else 0)
        wanted[:64]=words(1,phase,calls,size,stat_result,read_result,diagnostic,0)
        wanted[64:105]=words(0,0,0,9)+b'/bin/init'
        wanted[112:153]=words(1,0,65536,9)+b'/bin/init'
        if not missing:wanted[160:208]=words(*fixture['metadata']['/bin/init'])
    actual=get('exec_fetch_work',256)
    compare(actual,wanted,'complete native init-file acquisition work')
    return dict(attempted=attempted,private_bytes_compared=256,private_sha256=sha(actual),
        parser_calls=struct.unpack_from('<Q',actual,16)[0],last_parser_phase=struct.unpack_from('<Q',actual,8)[0],
        complete_stat_reply_bytes_compared=48,original_parser_object_preserved=True,
        assembly_parser_adapter_calls=0)


def observe(output,built,fixture,machine,kind,module=None):
    output=Path(output);symbols=built['physical_binding']['symbols'];start=symbols['__kernel_start']
    memory=Path(machine['dumps']['kernel-memory']['file']['path']).read_bytes()
    def at(address,size):
        assert start<=address and address+size<=start+len(memory)
        return memory[address-start:address-start+size]
    def get(name,size):return at(symbols[name],size)
    def external(name,address,size):
        row=machine['dumps'][name];data=Path(row['file']['path']).read_bytes();offset=address-row['address']
        assert 0<=offset and offset+size<=len(data);return data[offset:offset+size]
    low=Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra=Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    memory_proof=handoff(low,extra,get('boot_request',32),get('boot_work',16384))
    admitted=memory_proof['result']==0;positive=kind=='positive'
    pmm=pmm_observer.observe_pmm(get,symbols,low,extra,admitted)
    program=fixture['program'];disk_image=Path(fixture['image']).read_bytes();image=Path(program['path']).read_bytes()
    assert len(disk_image)==IMAGE_BYTES and sha(disk_image)==fixture['image_sha256']
    assert len(image)==program['bytes'] and sha(image)==program['sha256']
    if kind in ('low-ram','module-overlap'):
        assert memory_proof['signed_result']==(-12 if kind=='low-ram' else -16)
    else:assert admitted
    expected=[0]*32;expected[0]=int.from_bytes(b'HDKINIT1','little');expected[1]=1
    expected[2]=11 if positive else {'missing-second':4,'bad-elf':7,'bad-layout':7,'low-ram':1,'module-overlap':1,
        'missing-init':5,'directory-init':6,'oversize-init':5,'empty-init':7,'bad-read-block':6}[kind]
    statuses={'missing-second':(-2)&MASK,'bad-elf':2,'bad-layout':(-8)&MASK,'missing-init':(-2)&MASK,
        'directory-init':(-21)&MASK,'oversize-init':(-27)&MASK,'empty-init':1,'bad-read-block':(-5)&MASK}
    expected[3]=0 if positive else statuses.get(kind,memory_proof['result'])
    expected[15]=int(not positive);expected[16]=1;expected[17]=memory_proof['result'];expected[18]=int(admitted)
    expected[29]=symbols['boot_top']
    expected[30]=int(admitted)
    if admitted:expected[6]=expected[7]=1
    acquisition_called=admitted and kind!='missing-second'
    if acquisition_called:
        expected[8]=1 if kind in ('missing-init','oversize-init') else 2
        expected[9]=int(kind in ('positive','bad-elf','bad-layout','empty-init'))
        expected[20]=0 if kind=='missing-init' else fixture['metadata']['/bin/init'][2]
    wanted=expected_calls(fixture) if positive else []
    if positive:
        count=len(wanted);expected[4]=expected[5]=count;expected[10]=expected[11]=5
        expected[12]=expected[13]=1;expected[14]=wanted[-1]['result'];expected[21]=program['entry'];expected[22]=USER_RSP
        expected[23]=symbols['syscall_top']-224;expected[24]=expected[25]=symbols['syscall_top']-160;expected[26]=5
    compare(get('runtime_state',256),words(*expected),'complete runtime diagnostic state')
    exec_fetch=observe_exec_fetch(get,fixture,kind,acquisition_called)
    # These final bytes are observed directly. The preparation call itself is
    # inferred only from its static handoff and the final counter, not traced.
    preparation_runtime=get('exec_fetch_context',512)
    final_phase=struct.unpack_from('<Q',preparation_runtime,16)[0]
    final_import_count=struct.unpack_from('<Q',preparation_runtime,56)[0]
    assert final_import_count==expected[7]==int(admitted)
    if kind=='missing-second':assert final_phase==4 and final_import_count==1
    import_prepare=dict(final_phase=final_phase,final_import_count=final_import_count,
        complete_runtime_bytes_compared=512,runtime_sha256=sha(preparation_runtime),
        diagnostic_prefix_bytes_compared=256,private_exec_fetch_bytes_compared=256,
        import_refusal_observed=(kind=='missing-second'),snapshot_refusal_guest_executed=False,
        preparation_handoff_inferred_from_counter_and_static_binding=True,
        internal_native_calls_directly_observed=False,
        one_existing_runtime_root=True,new_allocations=0)
    compare(get('load_scratch',64),bytes(64),'untouched native ELF scratch')
    compare(get('plan_status',40),bytes(40),'five native plan results')
    compare(get('fill_status',40),bytes(40),'five native fill results')
    compare(get('user_second',4096),bytes(4096),'untouched adjacent user copy page')
    mapping,paging=observe_paging(get,symbols,built['physical_binding'],admitted,machine['cpu'],
        physical_pages=pmm['physical_pages'],claim_receipt=bytes.fromhex(pmm['claim_receipt_hex']),loader_alias_retired=positive)
    retirement=observe_loader_alias_retire(get,symbols,machine['cpu'],calls=int(positive),retired=positive)
    reload=observe_cr3_reload(get,symbols,admitted,machine['cpu'])
    pic=observe_pic_mask(get,symbols,admitted,machine)
    timer=observe_timer(get,symbols,positive,cpu=machine['cpu'])
    stop_report=observe_stop_report(get,not positive)
    descriptors=observe_descriptors(get,symbols,positive)
    activation=observe_activation(get,symbols,machine['cpu'])
    user_context=observe_user_context(get,symbols,program,positive,
                                      metadata_admitted=positive or kind=='bad-layout')
    elf_pages=observe_elf_pages(get,program,positive)
    boot_bytes=Path(built['executable']['image']['path']).read_bytes();parsed=elf(boot_bytes);readonly=0
    for segment in parsed['segments']:
        if segment['type']==1 and segment['flags']==5:
            compare(at(segment['physical'],segment['file_bytes']),boot_bytes[segment['offset']:segment['offset']+segment['file_bytes']],'complete immutable boot/native/readonly PT_LOAD');readonly+=segment['file_bytes']
    initial_context=host.namespace()+bytes(224+4192+9024)
    if positive:context=host.namespace()+wanted[-1]['packet']+wanted[-1]['arena']+wanted[-1]['state']
    elif acquisition_called:
        contents=[Path(fixture['files'][name]['payload_path']).read_bytes() for name in ('/vfs/alpha.bin','/vfs/beta.bin')]
        context=host.namespace()+bytes(224+4192)+host.canonical(host.imported_model(*contents))
    else:context=initial_context
    compare(get('bridge_context',13536),context,'complete persistent resident VFS context')
    compare(get('process_state',32),bytes(32),'active process lifecycle remains unchanged')
    if positive:
        last=wanted[-1]
        compare(get('saved',128),last['saved'],'last native saved syscall packet')
        compare(get('adapter_request',16),words(1,last['result']),'last full-u64 return adapter request')
        compare(get('captured_frame',8),words(symbols['syscall_top']-160),'captured frame ownership')
        compare(at(symbols['syscall_top']-160,160),last['raw_after'],'actual last raw frame after native return')
        compare(get('user_first',4096),last['user'],'complete final copy page')
        compare(get('gs_descriptor',32),words(symbols['syscall_callback'],symbols['syscall_top'],
                symbols['native_disk_init_timer_irq'],symbols['irq_state']),'complete GS syscall and IRQ callback descriptor')
        compare(get('initial_frame',160),bytes(120)+words(program['entry'],0x43,0x202,USER_RSP,0x3b),'native initial frame')
        data=bytearray(DATA_BYTES);data[:256]=image[4096:4352]
        data[256:304]=words(program['expected_hash'],USER_RSP,program['entry'],CODE+64,0,program['token'])
        data[304:336]=words(1,STACK+4032)+b'/bin/init\0'+bytes(6)
        for row in wanted:
            i=row['index'];data[RESULT_OFFSET+i*160:RESULT_OFFSET+(i+1)*160]=row['user_registers']
            data[HASH_OFFSET+i*8:HASH_OFFSET+(i+1)*8]=words(page_digest(row['user'],i))
        data[SCRATCH_OFFSET:SCRATCH_OFFSET+160]=last['user_registers']
        data[COUNTER_OFFSET:COUNTER_OFFSET+8]=words(len(wanted));data[DONE_OFFSET:DONE_OFFSET+8]=words(program['token'])
        stack=bytearray(expected_stack(program['entry']));struct.pack_into('<Q',stack,3896,0x202)
        allocated_memory=observe_allocated_user_memory(machine,pmm,
            expected_stack=stack,expected_code=image[:4096],expected_data=data)
        compare(get('stack_request',40),words(STACK,program['entry'],CODE+64,56,2),'native stack request')
        compare(get('stack_receipt',16),words(USER_RSP,192),'native stack receipt')
        plans=words(0,program['code_file_bytes'],4096,0,0)+b''.join(words(4096,256,DATA_BYTES,0,i) for i in range(4))
        compare(get('load_plans',200),plans,'five exact native page plans')
        compare(get('load_reply',32),words(program['entry'],64,56,2),'native admission metadata')
        compare(get('fill_receipts',80),(b'\xa5'+bytes(15))*5,'five native fill receipts')
        envelope=plans[-40:]+image+bytes(ELF_MAX-len(image))
    else:
        for name,size in (('saved',128),('adapter_request',16),('captured_frame',8),('user_first',4096),('gs_descriptor',32),
            ('initial_frame',160),('stack_receipt',16),
            ('load_plans',200),('fill_receipts',80)):
            compare(get(name,size),bytes(size),'no publication before rejection: '+name)
        # A complete generic ELF admission precedes the fixed-policy refusal.
        # Its metadata is published; no stack/page/user publication follows.
        rejected_metadata=words(program['entry'],64,56,2) if kind=='bad-layout' else bytes(32)
        compare(get('load_reply',32),rejected_metadata,'ELF admission metadata at refusal boundary')
        compare(get('stack_request',40),bytes(40),'untouched stack request on refusal')
        allocated_memory=observe_allocated_user_memory(machine,pmm)
        envelope=bytes(40)+(image+bytes(ELF_MAX-len(image)) if kind in ('bad-elf','bad-layout') else bytes(ELF_MAX))
    compare(get('elf_envelope',ELF_MAX+40),envelope,'whole native ELF envelope and unchanged tail')
    stat=words(*fixture['metadata']['/bin/init']) if acquisition_called and kind!='missing-init' else bytes(48)
    compare(get('file_stat',48),stat,'whole native disk-file stat')
    cpu=machine['cpu'];assert cpu['cr3']==symbols['pml4'] and cpu['cr2']==0
    assert cpu['cr0']&0x80010001==0x80010001 and cpu['cr4']&0x20 and not cpu['cr4']&0x211000
    assert not cpu['smm'] and not cpu['rfl']&0x400
    if positive:
        assert (cpu['cpl'],cpu['cs'],cpu['ss'],cpu['gs'],cpu['rsp'],cpu['hlt'],cpu['efer'])==(3,0x43,0x3b,0x3b,USER_RSP,0,0xd01)
        assert program['symbols']['user_pause']<=cpu['rip']<program['symbols']['user_pause_end']
        assert cpu['rfl']&0x200 and cpu['rax']==program['token']
        assert machine['stopped_reason']=='user-owned-pause-loop'
        assert (output/'debug.log').read_bytes()==b''
    else:
        assert (cpu['cpl'],cpu['cs'],cpu['ss'],cpu['hlt'],cpu['efer'])==(0,0x18,0x10,1,0xd00)
        assert cpu['rsp']==symbols['boot_top'] and cpu['rbx']&0xffffffff==memory_proof['actual_multiboot_info_pointer']
        assert symbols['halt_forever']<=cpu['rip']<=symbols['halt_forever']+4 and not cpu['rfl']&0x200
        expected_debug=f'disk-init stop phase=0x{expected[2]:016x} status=0x{expected[3]:016x}\n'
        assert (output/'debug.log').read_text()==expected_debug
        assert machine['stopped_reason']=='runtime-fail-stop'
    device=None
    if admitted:
        block=disk.block
        device=dict(zip(block.CONTEXT_FIELDS,struct.unpack('<32Q',external('context-reservation',CTX,256))))
        controlled=dict(magic=int.from_bytes(b'VBLK0003','little'),phase=1,pci_target=0x80002000,guest_features=32 if machine['readonly_media'] else 0,
            queue_size=1024,queue_pfn=DMA>>12,capacity_sectors=8192,avail_idx=8192,last_used_idx=8192,
            request_sector=8191,request_op=1,submissions=8192,completions=8192,last_used_head=0,last_used_len=513,
            last_status_byte=0,last_result=1,device_status=7,pci_identity=0x10011af4,failure_code=0)
        assert {n:device[n] for n in controlled}==controlled and device['polls']>=8192 and device['last_isr'] in (0,1)
        assert bool(device['host_features']&32)==machine['readonly_media']
        block.dma_expected(external('dma-reservation',DMA,0x9000),dict(ordinal=8192,operation=1,sector=8191,payload=disk_image[-512:]),[513]*1024, dma_base=DMA)
        compare(external('snapshot-reservation',IMAGE,IMAGE_BYTES),disk_image,'entire immutable device snapshot')
        for name,address,size in (('dma-reservation',0x5df000,4096),('dma-reservation',0x5e9000,4096),
            ('context-reservation',0x5ef000,4096),('context-reservation',CTX+256,4096-256),
            ('snapshot-reservation',0x7ff000,4096),('snapshot-reservation',0xc00000,4096)):
            compare(external(name,address,size),bytes(size),'untouched reservation padding: '+hex(address))
    module_proof=[]
    if module is not None:
        authored=Path(module).read_bytes();assert len(memory_proof['modules'])==1
        row=memory_proof['modules'][0];loaded=Path(machine['dumps']['module-0']['file']['path']).read_bytes()
        compare(loaded,authored,'whole real bootloader module payload retained')
        assert row['bytes']==len(authored);module_proof.append(dict(**row,sha256=sha(loaded),authored=identity(module)))
    else:assert not memory_proof['modules']
    if not admitted:
        # QEMU's zeroed RAM plus the actual independently supplied module is the
        # only expected content in these untouched reservations in this cohort.
        for name in ('dma-reservation','context-reservation','snapshot-reservation','snapshot-left-page'):
            if name not in machine['dumps']:continue
            if kind=='low-ram' and name=='snapshot-left-page':continue
            row=machine['dumps'][name];wanted_region=bytearray(row['bytes'])
            if module is not None:
                m=memory_proof['modules'][0];left=max(row['address'],m['start']);right=min(row['address']+row['bytes'],m['end'])
                if left<right:wanted_region[left-row['address']:right-row['address']]=Path(module).read_bytes()[left-m['start']:right-m['start']]
            compare(Path(row['file']['path']).read_bytes(),wanted_region,'untouched resources after real memory refusal: '+name)
    summaries=[dict(index=r['index'],cycle=r['cycle'],label=r['label'],result=r['signed_result'],
        user_registers_hex=r['user_registers'].hex(),user_page_digest=page_digest(r['user'],r['index']),
        expected_user_sha256=sha(r['user']),expected_canonical_sha256=sha(r['state'])) for r in wanted]
    write_json(output/'expected-calls.json',summaries)
    result=dict(status='PASS',kind=kind,memory_admission=memory_proof,module_proof=module_proof,
        actual_syscalls=len(wanted),completed_returns=len(wanted),persistent_cycles=len(wanted)//22,
        actual_native_frame_bridge_calls=len(wanted),assembly_frame_adapter_calls=0,
        internal_frame_adapter_call_counts_measured=False,
        internal_resident_bridge_call_counts_measured=False,
        internal_bridge_step_call_counts_measured=False,all_returned_general_registers_and_user_if_df_compared=True,
        full_user_return_register_bytes_compared=160*len(wanted),user_page_digests_compared=len(wanted),
        intermediate_user_pages_compared_bytewise=False,intermediate_kernel_context_copies=False,
        full_final_bridge_context_bytes_compared=13536,full_final_canonical_bytes_compared=9024,
        full_final_user_code_data_stack_bytes_compared=6*4096,full_final_copy_window_bytes_compared=8192,
        complete_runtime_state_bytes_compared=256,complete_native_elf_envelope_bytes_compared=ELF_MAX+40,
        complete_immutable_runtime_text_rodata_bytes_compared=readonly,physical_mapping=mapping,native_user_paging=paging,
        descriptor_tables=descriptors,native_descriptor_activation=activation,native_user_context=user_context,
        native_cr3_reload=reload,native_loader_alias_retire=retirement,
        native_pic_mask=pic,native_exec_fetch=exec_fetch,native_import_prepare=import_prepare,
        native_timer=timer,
        native_pmm=pmm,native_user_memory_claim=pmm['user_memory_claim'],allocated_user_memory=allocated_memory,
        native_stop_report=stop_report,
        native_elf_pages=elf_pages,device_context=device,snapshot_calls=int(admitted),sector_reads=8192 if admitted else 0,
        full_device_snapshot_bytes_compared=IMAGE_BYTES if admitted else 0,full_dma_bytes_compared=0x9000,
        fault_record_empty=True,native_syscall_call_limit=False,runtime_completion_oracle=False,
        unavailable_snapshot_padding_retained_opaque=(kind=='low-ram'),
        actual_native_entry_from_disk=positive,native_stack_receipt_used=positive,linux_exit_qualified=False,
        initial_argc_argv0_compared=positive,initial_argument_observation_bytes_compared=32 if positive else 0,
        native_stack_payload_bytes=192 if positive else 0,general_argv_envp_qualified=False,
        native_fixed_layout_refused=(kind=='bad-layout'),native_elf_metadata_admission_succeeded=(positive or kind=='bad-layout'),
        execve_qualified=False,per_read_ext2_backend=False,faultable_usercopy_qualified=False,
        external_stop_and_termination=True,build_runtime_image_sha256=built['executable']['image']['sha256'])
    write_json(output/'observations.json',result);return result
