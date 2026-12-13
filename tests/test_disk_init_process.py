#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe bounded init identity and terminal exit on the unchanged runtime."""
from __future__ import annotations
import argparse,json,struct,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Native qualification requires Python assertions')
import disk_init_runtime_support as support
import disk_init_pmm_observer as pmm_observer
import test_disk_init_runtime as original
import ext2_fixture_support as fixture_tools
from test_x86_virtio_blk_legacy import QEMU_SHA256,artifact_manifest,command,executable
from disk_init_fstat_support import expected_fstat,STAT_BYTES,STAT_OBSERVATIONS_AT
ROOT,sha,words=support.ROOT,support.sha,support.words
IDENTITIES={39:1,186:1,110:0,102:0,104:0,107:0,108:0}


def process_plan(number,status):
    base=support.COPY;high=0x13579bdf00000000
    rows=[
        ('getpid',39,0,0,0,0),
        ('fstat-before-open',5,0,base+512,0,0),
        ('open-alpha',2,base+32,0,0,0),
        ('fstat-alpha',5,0,base+512,0,0),
        ('gettid',186,0,0,0,0),
        ('dup-alpha',32,0,0,0,0),
        ('fstat-alias-high',high|5,high|1,base+3952,0,0),
        ('getuid',102,0,0,0,0),
        ('read-alpha',0,0,base+128,17,0),
        ('fstat-after-read',5,1,base+1024,0,0),
        ('geteuid-high',high|107,0,0,0,0),
        ('seek-alias-current',8,1,0,1,0),
        ('fstat-after-seek',5,0,base+17,0,0),
        ('fstat-overrun',5,0,base+3953,0,0),
        ('fstat-bad-fd-pointer',5,-1,0,0,0),
        ('getgid',104,0,0,0,0),
        ('open-beta',2,base+64,0,0,0),
        ('fstat-beta',5,2,base+512,0,0),
        ('fstat-missing-fd',5,7,base+512,0,0),
        ('getegid',108,0,0,0,0),
        ('read-beta',0,2,base+256,13,0),
        ('getppid',110,0,0,0,0),
        ('unsupported',9999,0,0,0,0),
        ('getpid-high',high|39,0,0,0,0),
        ('terminal-exit',high|number,status,0,0,0)]
    return [dict(label=label,nr=nr,rdi=rdi,rsi=rsi,rdx=rdx,r10=r10,fill=0x31+index)
            for index,(label,nr,rdi,rsi,rdx,r10) in enumerate(rows)]


def expected(fixture):
    program=fixture['program']
    contents=[Path(fixture['files'][name]['payload_path']).read_bytes()
              for name in ('/vfs/alpha.bin','/vfs/beta.bin')]
    model=support.host.imported_model(*contents);state=support.host.canonical(model)
    packet,arena=bytes(224),bytes(4192)
    namespace=support.host.namespace();returned=[];rip=program['symbols']['user_return']
    for index,call in enumerate(program['plan']):
        nr=call['nr']&0xffffffff
        regs=dict(support.raw.SEEDS,rax=call['nr'],rdi=call['rdi'],rsi=call['rsi'],
                  rdx=call['rdx'],r10=call['r10'],rcx=rip,r11=0x202,rsp=support.USER_RSP)
        frame=words(*(regs[name] for name in support.raw.RAW_ORDER),
                    rip,0x43,0x202,support.USER_RSP,0x3b)
        saved=words(*(regs[name] for name in support.raw.SAVED_ORDER))
        page=bytearray(bytes([call['fill']])*4096)
        page[32:40]=b'alpha\0\0\0';page[64:72]=b'beta\0\0\0\0';user=bytes(page)
        if nr in (60,231):
            assert index==len(program['plan'])-1
            assert [row[1] for row in model.fds[:3]]==[0,0,1]
            assert model.ofds[0][2]==17 and model.ofds[1][2]==13
            before_cleanup=state;cleanup=bytearray(224)
            struct.pack_into('<Q',cleanup,0,436);struct.pack_into('<Q',cleanup,32,0xffffffff)
            result,packet,arena,state=support.unified.model_result(model,bytes(cleanup),arena,state)
            assert result==0 and all(row[1] is None for row in model.fds+model.ofds)
            assert state[768:]==before_cleanup[768:]
            context=namespace+packet+arena+state+saved+bytes(16)+words(1,call['rdi']&255,nr,0)
            return dict(returned=returned,frame=frame,saved=saved,user=user,context=context,
                        state=state,number=nr,status=call['rdi']&255,before_cleanup=before_cleanup)
        if nr in IDENTITIES:
            value=IDENTITIES[nr]
        elif nr==5:
            value,user=expected_fstat(model,call['rdi'],call['rsi'],user)
        else:
            value,packet,arena,state=support.unified.model_result(model,saved+namespace,user+arena[4096:],state)
            user=arena[:4096]
        after=dict(regs,rax=value)
        registers=words(*(after[name] for name in support.raw.RAW_ORDER),
                        support.USER_RSP,0x202,0x43,0x3b,0x3b)
        stat=(user[call['rsi']-support.COPY:call['rsi']-support.COPY+STAT_BYTES]
              if nr==5 and value==0 else None)
        returned.append(dict(index=index,label=call['label'],result=value,registers=registers,user=user,
                             fstat=nr==5,stat_record=stat))
    raise AssertionError('process workload must terminate')


def observe(output,built,fixture,machine):
    symbols=built['physical_binding']['symbols'];start=symbols['__kernel_start']
    memory=Path(machine['dumps']['kernel-memory']['file']['path']).read_bytes()
    def at(address,size):
        assert start<=address and address+size<=start+len(memory)
        return memory[address-start:address-start+size]
    def get(name,size):return at(symbols[name],size)
    def external(name,address,size):
        row=machine['dumps'][name];content=Path(row['file']['path']).read_bytes()
        offset=address-row['address'];assert 0<=offset and offset+size<=len(content)
        return content[offset:offset+size]
    compare=support.compare;wanted=expected(fixture);returned=wanted['returned']
    program=fixture['program'];image=Path(program['path']).read_bytes()
    low=Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra=Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    handoff=support.handoff(low,extra,get('boot_request',32),get('boot_work',16384))
    assert handoff['result']==0 and not handoff['modules']
    pmm=pmm_observer.observe_pmm(get,symbols,low,extra,True)
    diagnostic=[0]*32
    diagnostic[0]=int.from_bytes(b'HDKINIT1','little');diagnostic[1]=1;diagnostic[2]=16
    diagnostic[4]=len(returned)+1;diagnostic[5]=len(returned)
    diagnostic[6]=diagnostic[7]=1;diagnostic[8]=2;diagnostic[9]=1
    diagnostic[10]=diagnostic[11]=5;diagnostic[12]=diagnostic[13]=1
    diagnostic[14]=returned[-1]['result'];diagnostic[16]=diagnostic[18]=1
    diagnostic[20]=len(image);diagnostic[21]=program['entry'];diagnostic[22]=support.USER_RSP
    diagnostic[23]=symbols['syscall_top']-224
    diagnostic[24]=diagnostic[25]=symbols['syscall_top']-160
    diagnostic[26]=5;diagnostic[27]=wanted['status'];diagnostic[28]=wanted['number']
    diagnostic[29]=symbols['boot_top'];diagnostic[30]=1
    compare(get('runtime_state',256),words(*diagnostic),'complete terminal diagnostics')
    compare(get('frame_bridge_context',13712),wanted['context'],'complete process/VFS context')
    compare(get('process_state',32),words(1,wanted['status'],wanted['number'],0),'terminal record')
    compare(at(symbols['syscall_top']-160,160),wanted['frame'],'exit frame has no published return')
    compare(get('user_first',4096),wanted['user'],'complete unchanged exit user copy window')
    compare(get('user_second',4096),bytes(4096),'adjacent copy page unchanged')
    data=bytearray(support.DATA_BYTES);data[:256]=image[4096:4352]
    data[256:304]=words(program['expected_hash'],support.USER_RSP,program['entry'],support.CODE+64,0,program['token'])
    data[304:336]=words(1,support.STACK+4032)+b'/bin/init\0'+bytes(6)
    for row in returned:
        index=row['index'];begin=support.RESULT_OFFSET+index*160
        data[begin:begin+160]=row['registers'];begin=support.HASH_OFFSET+index*8
        data[begin:begin+8]=words(support.page_digest(row['user'],index))
        if row['stat_record'] is not None:
            assert program['full_stat_records_observed']
            begin=STAT_OBSERVATIONS_AT+index*STAT_BYTES
            data[begin:begin+STAT_BYTES]=row['stat_record']
    data[support.SCRATCH_OFFSET:support.SCRATCH_OFFSET+160]=returned[-1]['registers']
    data[support.COUNTER_OFFSET:support.COUNTER_OFFSET+8]=words(len(returned))
    assert data[support.DONE_OFFSET:support.DONE_OFFSET+8]==bytes(8)
    stack=bytearray(support.expected_stack(program['entry']));struct.pack_into('<Q',stack,3896,0x202)
    allocated_memory=support.observe_allocated_user_memory(machine,pmm,
        expected_stack=stack,expected_code=image[:4096],expected_data=data)
    compare(get('stack_request',40),words(support.STACK,program['entry'],support.CODE+64,56,2),'native stack request')
    compare(get('stack_receipt',16),words(support.USER_RSP,192),'native stack receipt')
    mapping,paging=support.observe_paging(get,symbols,built['physical_binding'],True,machine['cpu'],
        physical_pages=pmm['physical_pages'],claim_receipt=bytes.fromhex(pmm['claim_receipt_hex']),loader_alias_retired=True)
    retirement = support.observe_loader_alias_retire(get,symbols,machine['cpu'],calls=1,retired=True)
    descriptors=support.observe_descriptors(get,symbols,True)
    activation=support.observe_activation(get,symbols,machine['cpu'])
    reload=support.observe_cr3_reload(get,symbols,True,machine['cpu'])
    pic=support.observe_pic_mask(get,symbols,True,machine)
    timer=support.observe_timer(get,symbols,True,cpu=machine['cpu'])
    stop_report=support.observe_stop_report(get,False)
    user_context=support.observe_user_context(get,symbols,program,True)
    elf_pages=support.observe_elf_pages(get,program,True)
    boot=Path(built['executable']['image']['path']).read_bytes();parsed=support.elf(boot)
    for segment in parsed['segments']:
        if segment['type']==1 and segment['flags']==5:
            compare(at(segment['physical'],segment['file_bytes']),
                    boot[segment['offset']:segment['offset']+segment['file_bytes']],
                    'complete immutable runtime text and readonly data')
    disk=Path(fixture['image']).read_bytes()
    compare(external('snapshot-reservation',support.IMAGE,support.IMAGE_BYTES),disk,'retained disk snapshot')
    device=dict(zip(support.disk.block.CONTEXT_FIELDS,
                    struct.unpack('<32Q',external('context-reservation',support.CTX,256))))
    assert device['submissions']==device['completions']==8192
    assert device['phase']==1 and device['queue_pfn']==support.DMA>>12
    assert device['failure_code']==0 and device['last_result']==1
    assert device['request_sector']==8191 and device['device_status']==7
    support.disk.block.dma_expected(external('dma-reservation',support.DMA,0x9000),
        dict(ordinal=8192,operation=1,sector=8191,payload=disk[-512:]),[513]*1024, dma_base=support.DMA)
    cpu=machine['cpu']
    assert machine['stopped_reason']=='process-exited'
    assert cpu['cpl']==0 and cpu['hlt']==1 and not cpu['smm']
    assert cpu['cs']&3==cpu['ss']&3==0 and not cpu['rfl']&0x600
    assert cpu['rsp']==symbols['syscall_top']-224
    assert cpu['cr3']==symbols['pml4'] and cpu['cr2']==0
    assert symbols['process_halt']<=cpu['rip']<=symbols['process_halt']+4
    assert (Path(output)/'debug.log').read_bytes()==b''
    support.write_json(Path(output)/'expected-process.json',dict(
        number=wanted['number'],status=wanted['status'],
        process_record=words(1,wanted['status'],wanted['number'],0).hex(),
        canonical_sha256=sha(wanted['state']),before_cleanup_sha256=sha(wanted['before_cleanup']),
        raw_frame_sha256=sha(wanted['frame']),context_sha256=sha(wanted['context']),
        returns=[dict(index=row['index'],label=row['label'],result=support.host.signed(row['result']),
                      registers_hex=row['registers'].hex(),user_sha256=sha(row['user']),
                      stat_record_hex=row['stat_record'].hex() if row['stat_record'] else None)
                 for row in returned]))
    return dict(status='PASS',actual_syscalls=len(returned)+1,completed_returns=len(returned),
                process_exit_returns=0,exit_status=wanted['status'],terminating_syscall=wanted['number'],
                all_descriptors_and_ofds_closed=True,inode_bytes_and_execution_pin_retained=True,
                complete_frame_context_user_data_stack_compared=True,
                initial_argc_argv0_compared=True,initial_argument_observation_bytes_compared=32,
                native_stack_payload_bytes=192,general_argv_envp_qualified=False,
                fstat_calls=sum(row['fstat'] for row in returned),
                complete_stat_bytes_compared=sum(STAT_BYTES for row in returned if row['stat_record'] is not None),
                fstat_preserved_fd_ofd_inode_and_cursor_state=True,
                full_return_register_bytes_compared=160*len(returned),
                native_terminal_halt_observed=True,device_and_address_space_resources_retained=True,
                page_tables=mapping,native_user_paging=paging,native_loader_alias_retire=retirement,memory_admission=handoff,native_pmm=pmm,
                native_user_memory_claim=pmm['user_memory_claim'],allocated_user_memory=allocated_memory,
                descriptor_tables=descriptors,native_descriptor_activation=activation,native_cr3_reload=reload,
                native_pic_mask=pic,
                native_timer=timer,
                native_stop_report=stop_report,
                native_user_context=user_context,native_elf_pages=elf_pages)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report','qemu','qemu-binary','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    for name,value in vars(args).items():setattr(args,name,value.resolve())
    built=support.runtime.verify_runtime(args.runtime_report)
    assert built['status']=='BUILT' and built['runtime_qualified'] is False
    output=args.output;output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-process-qualification.v1',status='FAIL',
        output=str(output),runtime_report=support.identity(args.runtime_report),
        runtime_image=built['executable']['image'],full_linux_acceptance='HOLD',
        process_runtime_qualified=False,full_linux_exit_qualified=False,
        wait_reaping_signals_qualified=False,single_init_process=True,results=[])
    save=lambda:support.write_json(output/'report.json',report)
    try:
        paths=set(original.source_paths())|{Path(__file__).resolve()}
        sources={str(path.relative_to(ROOT)):support.identity(path) for path in sorted(paths)}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            content=(ROOT/name).read_bytes();assert sha(content)==row['sha256'];target.write_bytes(content)
        tools={name:support.identity(executable(name)) for name in ('as','ld','objdump')}
        tools.update(python=support.identity(Path(sys.executable).resolve()),
                     qemu=support.identity(args.qemu),qemu_binary=support.identity(args.qemu_binary))
        for name in ('mke2fs','debugfs','e2fsck'):
            tools[name]=support.identity(fixture_tools.executable(name))
        assert tools['qemu_binary']['sha256']==QEMU_SHA256
        commands=[];version=command(output,'qemu-version',[args.qemu,'--version'],commands).decode()
        assert '10.0.13' in version
        frozen=time.monotonic_ns();assert frozen>built['image_frozen_monotonic_ns']
        report.update(source_inputs=sources,tools=tools,commands=commands,all_inputs_frozen_monotonic_ns=frozen)
        save()
        for board in ('pc','q35'):
            for number,status in ((60,0),(60,257),(231,-1)):
                name=f'{board}-{number}-{status}';case=output/name;case.mkdir()
                variant='a' if number==60 else 'b'
                program=support.user_program(case/'program',frozen,variant,plan=process_plan(number,status),observe_fstat=True)
                fixture=support.make_disk(case/'disk',program,1024 if variant=='a' else 4096,frozen)
                initial=Path(fixture['image']).read_bytes()
                machine=support.run_machine(case,board,64,args.qemu,built,fixture)
                observations=observe(case,built,fixture,machine)
                assert Path(fixture['image']).read_bytes()==initial
                row=dict(name=name,status='PASS',program=program,fixture=fixture,machine=machine,
                         observations=observations,disk_unchanged=True)
                support.write_json(case/'report.json',row);report['results'].append(row);save()
        original.verify_inputs(report)
        report.update(status='PASS',process_runtime_qualified=True,boots=len(report['results']),
            actual_syscalls=sum(row['observations']['actual_syscalls'] for row in report['results']),
            completed_returns=sum(row['observations']['completed_returns'] for row in report['results']),
            fstat_calls=sum(row['observations']['fstat_calls'] for row in report['results']),
            complete_stat_bytes_compared=sum(row['observations']['complete_stat_bytes_compared'] for row in report['results']),
            artifact_manifest=artifact_manifest(output))
        original.verify_inputs(report)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:save()
    print(json.dumps({name:report[name] for name in
                      ('status','process_runtime_qualified','boots','actual_syscalls','completed_returns',
                       'fstat_calls','complete_stat_bytes_compared')}))


if __name__=='__main__':
    main()
