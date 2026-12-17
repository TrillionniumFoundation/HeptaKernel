#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe documented loader-alias API refusals using static test callers.

The supplied address+1 case and an ordinary repeated call execute unchanged
native objects. QMP only observes and terminates; no live memory or CPU-control
state is modified. These are caller variants, not the standard runtime image.
"""
from __future__ import annotations
import argparse,json,struct,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Loader alias API qualification requires Python assertions')
import disk_init_runtime_support as support
import disk_init_pmm_observer as pmm_observer
import ext2_fixture_support as fixture_tools
from test_x86_virtio_blk_legacy import QEMU_SHA256,artifact_manifest,command,executable
ROOT,sha,identity,words=support.ROOT,support.sha,support.identity,support.words
ARGUMENTS=b'loader_alias_retire_arguments_site:\n    leaq paging_request(%rip),%rdi\n'
GUARD=b'loader_alias_retire_guard_return:\n'
REPLAY=b'''loader_alias_replay_count_site:
loader_alias_replay_count_observe_arguments_site:
    xorl %ecx,%ecx
    leaq loader_alias_retire_state(%rip),%rdi
    movl $16,%esi
    movl $0,%edx
loader_alias_replay_count_observe_call_site:
    call native_disk_init_boot_observe
loader_alias_replay_count_observe_call_return:
    testq %rax,%rax
    jne fatal_status
loader_alias_replay_count_observe_guard_return:
loader_alias_replay_arguments_site:
    leaq paging_request(%rip),%rdi
    leaq pml4(%rip),%rsi
    leaq loader_alias_retire_receipt(%rip),%rdx
loader_alias_replay_call_site:
    call native_disk_init_loader_alias_retire
loader_alias_replay_call_return:
loader_alias_replay_status_observe_arguments_site:
    movq %rax,%rcx
    leaq loader_alias_retire_state(%rip),%rdi
    movl $16,%esi
    movl $1,%edx
loader_alias_replay_status_observe_call_site:
    call native_disk_init_boot_observe
loader_alias_replay_status_observe_call_return:
    testq %rax,%rax
    jne fatal_status
loader_alias_replay_status_observe_guard_return:
loader_alias_replay_guard_return:
'''
CASES={'unaligned-request':dict(calls=1,status=6,retired=False,request_delta=1),
       'occupied-receipt-replay':dict(calls=2,status=17,retired=True,request_delta=0)}


def source_paths(original):
    paths=set(support.runtime.profile(original).source_paths())|{Path(__file__).resolve(),support.disk.USER_PROGRAM_TEMPLATE}
    for module in tuple(sys.modules.values()):
        name=getattr(module,'__file__',None)
        if name:
            path=Path(name).resolve()
            if path.is_relative_to(ROOT) and path.is_file():paths.add(path)
    return sorted(paths)


def bind_variant(original,linked,physical,case):
    """Bind changed provider arguments while retaining ordinary HIA publications."""
    selected_runtime=support.runtime.profile(original)
    symbols=physical['symbols'];segments=[];observations=[]
    assert linked['sealed_inputs']['object_sha256']==original['native']['object_sha256']
    assert linked['sealed_inputs']['objects']==len(original['native']['object_paths'])==selected_runtime.NATIVE_OBJECT_COUNT
    assert symbols['loader_alias_retire_count_site']==symbols['elf_pages_guard_return']
    def publication(prefix,event):
        name=prefix+('_count' if event==0 else '_status')+'_observe'
        site=symbols[name+'_arguments_site']
        capture=b'\x31\xc9' if event==0 else b'\x48\x89\xc1'
        arguments=capture+b'\x48\x8d\x3d'+struct.pack('<i',
            symbols['loader_alias_retire_state']-(site+len(capture)+7))
        arguments+=b'\xbe'+struct.pack('<I',16)+b'\xba'+struct.pack('<I',event)
        called,returned=symbols[name+'_call_site'],symbols[name+'_call_return']
        assert len(arguments)==(19 if event==0 else 20)
        assert site+len(arguments)==called and called+5==returned
        call=b'\xe8'+struct.pack('<i',symbols['native_disk_init_boot_observe']-returned)
        guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
        after=symbols[name+'_guard_return'];assert after==returned+9
        segments.extend(((site,arguments),(called,call),(returned,guard)))
        observations.append(dict(prefix=prefix,event=event,root_bytes=16,machine_words=4,
            full_status_bits=64,count_or_status_owned_by_hia=True,
            site=site,call_site=called,guard_return=after))
        return site,after
    for prefix,delta in [('loader_alias_retire',case['request_delta'])]+([('loader_alias_replay',0)] if case['calls']==2 else []):
        count_site,count_return=publication(prefix,0)
        assert count_site==symbols[prefix+'_count_site']
        args_site=symbols[prefix+'_arguments_site'];assert count_return==args_site
        arguments=bytearray()
        for opcode,target,offset in ((b'\x48\x8d\x3d','paging_request',delta),
            (b'\x48\x8d\x35','pml4',0),(b'\x48\x8d\x15','loader_alias_retire_receipt',0)):
            arguments.extend(opcode+struct.pack('<i',symbols[target]+offset-(args_site+len(arguments)+7)))
        call_site=symbols[prefix+'_call_site'];returned=symbols[prefix+'_call_return']
        assert call_site==args_site+21 and returned==call_site+5
        call=b'\xe8'+struct.pack('<i',symbols['native_disk_init_loader_alias_retire']-returned)
        status_site,status_return=publication(prefix,1)
        assert status_site==returned and status_return==symbols[prefix+'_guard_return']
        segments.extend(((args_site,bytes(arguments)),(call_site,call)))
    if case['calls']==2:
        assert symbols['loader_alias_retire_guard_return']==symbols['loader_alias_replay_count_site']
        assert symbols['loader_alias_replay_guard_return']==symbols['anon_init_arguments_site']
    else:assert symbols['loader_alias_retire_guard_return']==symbols['anon_init_arguments_site']
    for key in ('linked','image'):
        parsed=support.elf(Path(linked[key]['path']).read_bytes());section=parsed['sections']['.text']
        for address,wanted in segments:
            at=address-section['address']
            assert 0<=at and at+len(wanted)<=section['size']
            assert section['data'][at:at+len(wanted)]==wanted,(key,address)
        for name in ('native_disk_init_boot_observe','native_disk_init_loader_alias_retire'):
            assert parsed['symbols'][name]['value']==symbols[name]
    standard_calls=support.runtime.call_binding(linked['linked']['path'],linked['image']['path'],symbols)
    expected_calls={104:41,105:43,106:44}[selected_runtime.NATIVE_OBJECT_COUNT]
    assert len(standard_calls)==len(selected_runtime.CALLS)==expected_calls
    stack=support.runtime.stack_binding(linked['linked']['path'],linked['image']['path'],symbols)
    policy=support.runtime.boot_policy_binding(linked['linked']['path'],linked['image']['path'],symbols)
    assert len(observations)==case['calls']*2
    return dict(test_only_caller_variant=True,standard_caller_binding_claimed=False,
        same_native_objects=True,native_object_count=len(original['native']['object_paths']),unchanged_native_object_sha256=original['native']['object_sha256'],
        retirement_calls_bound=case['calls'],request_pointer_delta=case['request_delta'],
        first_call_after_successful_elf_fill=True,all_calls_before_stack_phase=True,
        repeated_call_uses_identical_valid_arguments=case['calls']==2,
        observation_publications_owned_by_hia=True,assembly_observation_publications=False,
        original_privileged_provider_retained=True,ordinary_observations=observations,
        native_call_binding=standard_calls,stack_binding=stack,boot_policy_binding=policy,
        exact_caller_segments=[dict(address=address,bytes=len(data),hex=data.hex()) for address,data in segments])


def build_variant(output,name,case,original):
    selected_runtime=support.runtime.profile(original)
    output.mkdir();source=selected_runtime.BOOT.read_bytes()
    assert source.count(ARGUMENTS)==source.count(GUARD)==1
    if case['request_delta']:
        replacement=ARGUMENTS.replace(b'paging_request(%rip)',b'paging_request+1(%rip)')
        changed=source.replace(ARGUMENTS,replacement)
        assert changed.replace(replacement,ARGUMENTS)==source
    else:
        changed=source.replace(GUARD,GUARD+REPLAY)
        assert changed.replace(GUARD+REPLAY,GUARD)==source
    assert changed!=source
    source_path,obj=output/'caller.S',output/'caller.o';source_path.write_bytes(changed);commands=[]
    command(output,'assemble',[original['tools']['cc']['path'],'-m64','-c','-nostdlib','-fno-pie',source_path,'-o',obj],commands)
    linked=selected_runtime.native.link_native(output/'linked',obj,selected_runtime.LINKER,original['native'])
    physical=support.runtime.physical_binding(linked['linked']['path'])
    result=dict(schema='heptakernel.loader-alias-retire-api-image.v1',variant=name,
        test_only_caller_variant=True,standard_caller_binding_claimed=False,
        original_boot_source=identity(selected_runtime.BOOT),caller_source=identity(source_path),
        executable=linked,physical_binding=physical,argument_binding=bind_variant(original,linked,physical,case),
        native_object_sha256=original['native']['object_sha256'],commands=commands)
    support.write_json(output/'variant.json',result);return result


def observe(output,candidate,fixture,machine,case):
    symbols=candidate['physical_binding']['symbols'];start=symbols['__kernel_start']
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
    handoff=support.handoff(low,extra,get('boot_request',32),get('boot_work',16384))
    assert handoff['result']==0 and not handoff['modules']
    pmm=pmm_observer.observe_pmm(get,symbols,low,extra,True)
    user=fixture['program'];image=Path(user['path']).read_bytes()
    assert len(image)==user['bytes']==4352 and sha(image)==user['sha256']
    expected=[0]*32;expected[0]=int.from_bytes(b'HDKINIT1','little');expected[1]=1
    expected[2],expected[3],expected[15]=8,case['status'],1
    expected[6]=expected[7]=expected[9]=expected[16]=expected[18]=expected[30]=1
    expected[8]=2;expected[10]=expected[11]=expected[26]=5
    expected[20]=len(image);expected[21]=user['entry'];expected[29]=symbols['boot_top']
    support.compare(get('runtime_state',256),words(*expected),'whole phase8 API refusal diagnostics')
    cpu=machine['cpu']
    mappings,paging=support.observe_paging(get,symbols,candidate['physical_binding'],True,cpu,
        physical_pages=pmm['physical_pages'],claim_receipt=bytes.fromhex(pmm['claim_receipt_hex']),
        loader_alias_retired=case['retired'],anonymous_initialized=False)
    retirement=support.observe_loader_alias_retire(get,symbols,cpu,
        calls=case['calls'],status=case['status'],retired=case['retired'])
    reload=support.observe_cr3_reload(get,symbols,True,cpu)
    pic=support.observe_pic_mask(get,symbols,True,machine)
    timer=support.observe_timer(get,symbols,False,cpu=cpu)
    descriptors=support.observe_descriptors(get,symbols,False)
    activation=support.observe_activation(get,symbols,cpu)
    stop=support.observe_stop_report(get,True)
    pages=support.observe_elf_pages(get,user,True)
    allocated=support.observe_allocated_user_memory(machine,pmm,expected_code=image[:4096],
        expected_data=image[4096:]+bytes(support.DATA_BYTES-256))
    assert allocated['initialized_pages']==['code','data0','data1','data2','data3'] and allocated['opaque_pages']==['stack']
    startup=words(user['entry'],64,56,2)+words(support.STACK,user['entry'],support.CODE+64,56,2)+bytes(16)
    support.compare(get('startup',88),startup,'metadata and stack request published, stack receipt untouched')
    context_request=words(2,symbols['__kernel_start'],symbols['__kernel_end'],symbols['syscall_callback'],
        symbols['syscall_stack'],symbols['syscall_top'],symbols['user_context'],0,
        symbols['native_disk_init_timer_irq'],symbols['irq_state'])
    support.compare(get('user_context_request',80),context_request,'complete unused user-context request')
    for name,size in (('user_context',192),('user_context_state',16),('captured_frame',8),
        ('user_first',8192),('syscall_stack',262144),('fault_stack',16384),('load_scratch',64)):
        support.compare(get(name,size),bytes(size),'later root untouched at API refusal: '+name)
    contents=[Path(fixture['files'][name]['payload_path']).read_bytes() for name in ('/vfs/alpha.bin','/vfs/beta.bin')]
    vfs=support.host.namespace()+bytes(224+4192)+support.host.canonical(support.host.imported_model(*contents))+bytes(176)
    support.compare(get('frame_bridge_context',13712),vfs,'complete imported VFS and untouched process/syscall state')
    plans=words(0,user['code_file_bytes'],4096,0,0)+b''.join(words(4096,256,support.DATA_BYTES,0,i) for i in range(4))
    support.compare(get('elf_envelope',support.ELF_MAX+40),plans[-40:]+image+bytes(support.ELF_MAX-len(image)),
        'whole ELF envelope including final native plan')
    support.compare(get('file_stat',48),words(*fixture['metadata']['/bin/init']),'whole native disk file stat')
    boot=Path(candidate['executable']['image']['path']).read_bytes();immutable=0
    for segment in support.elf(boot)['segments']:
        if segment['type']==1 and segment['flags']==5:
            support.compare(at(segment['physical'],segment['file_bytes']),boot[segment['offset']:segment['offset']+segment['file_bytes']],
                'whole immutable caller/native load segment');immutable+=segment['file_bytes']
    disk=Path(fixture['image']).read_bytes();assert len(disk)==support.IMAGE_BYTES and sha(disk)==fixture['image_sha256']
    support.compare(external('snapshot-reservation',support.IMAGE,support.IMAGE_BYTES),disk,'whole immutable disk snapshot')
    block=support.disk.block
    device=dict(zip(block.CONTEXT_FIELDS,struct.unpack('<32Q',external('context-reservation',support.CTX,256))))
    controlled=dict(magic=int.from_bytes(b'VBLK0003','little'),phase=1,pci_target=0x80002000,guest_features=32,
        queue_size=1024,queue_pfn=support.DMA>>12,capacity_sectors=8192,avail_idx=8192,last_used_idx=8192,
        request_sector=8191,request_op=1,submissions=8192,completions=8192,last_used_head=0,last_used_len=513,
        last_status_byte=0,last_result=1,device_status=7,pci_identity=0x10011af4,failure_code=0)
    assert {k:device[k] for k in controlled}==controlled and device['polls']>=8192 and device['last_isr'] in (0,1)
    block.dma_expected(external('dma-reservation',support.DMA,0x9000),
        dict(ordinal=8192,operation=1,sector=8191,payload=disk[-512:]),[513]*1024, dma_base=support.DMA)
    assert (cpu['cpl'],cpu['cs'],cpu['ss'],cpu['hlt'],cpu['efer'])==(0,0x18,0x10,1,0xd00)
    assert cpu['cr3']==symbols['pml4'] and cpu['cr2']==0 and not cpu['smm'] and not cpu['rfl']&0x600
    assert cpu['cr0']&0x80010001==0x80010001 and cpu['cr4']&0x20 and not cpu['cr4']&0x211000
    assert cpu['rsp']==symbols['boot_top'] and symbols['halt_forever']<=cpu['rip']<=symbols['halt_forever']+4
    assert machine['stopped_reason']=='runtime-fail-stop' and machine['returncode']==0
    message=f'disk-init stop phase=0x{8:016x} status=0x{case["status"]:016x}\n'
    assert (output/'debug.log').read_bytes()==message.encode()
    return dict(status='PASS',actual_syscalls=0,completed_returns=0,exact_runtime_state_words=expected,
        phase=8,native_refusal_status=case['status'],native_loader_alias_retire=retirement,
        memory_admission=handoff,native_pmm=pmm,native_user_memory_claim=pmm['user_memory_claim'],allocated_user_memory=allocated,
        physical_mapping=mappings,native_user_paging=paging,native_cr3_reload=reload,native_pic_mask=pic,native_timer=timer,
        descriptor_tables=descriptors,native_descriptor_activation=activation,native_stop_report=stop,native_elf_pages=pages,
        unpublished_user_context_bytes_compared=192,unused_user_context_request_bytes_compared=80,
        startup_bytes_compared=88,stack_contents_opaque_before_initializer=True,
        imported_vfs_and_process_bytes_compared=13712,complete_immutable_load_bytes_compared=immutable,
        elf_envelope_bytes_compared=support.ELF_MAX+40,initialized_physical_bytes_compared=20480,
        all_six_claims_retained=True,kernel_page_allocations=6,kernel_page_frees=0,
        backing_disk_unchanged=True,backing_disk_bytes_compared=len(disk),exact_debug_message=message,
        test_only_caller_variant=True,standard_caller_binding_claimed=False,live_guest_memory_modified=False,
        live_cpu_control_state_modified=False,tlb_cache_state_directly_observed=False,
        full_linux_acceptance='HOLD')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report','qemu','qemu-binary','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    for name,value in vars(args).items():setattr(args,name,value.resolve())
    original=support.runtime.verify_runtime(args.runtime_report);output=args.output;output.mkdir(parents=True,exist_ok=False)
    selected_runtime=support.runtime.profile(original)
    report=dict(schema='heptakernel.loader-alias-retire-api-qualification.v1',status='FAIL',output=str(output),
        runtime_report=identity(args.runtime_report),original_image=original['executable']['image'],
        full_linux_acceptance='HOLD',runtime_qualified=False,test_only_caller_variants=True,
        standard_caller_binding_claimed=False,native_implementation_changed=False,
        live_guest_memory_modified=False,live_cpu_control_state_modified=False,variants={},results=[])
    def save():support.write_json(output/'report.json',report)
    try:
        inputs=source_paths(original);sources={str(path.relative_to(ROOT)):identity(path) for path in inputs}
        for path in inputs:
            target=output/'inputs'/path.relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(path.read_bytes())
        tools={n:identity(executable(n)) for n in ('as','ld','objdump')}
        tools.update(python=identity(Path(sys.executable).resolve()),qemu=identity(args.qemu),qemu_binary=identity(args.qemu_binary))
        for n in ('mke2fs','debugfs','e2fsck'):tools[n]=identity(fixture_tools.executable(n))
        assert tools['qemu_binary']['sha256']==QEMU_SHA256
        commands=[];version=command(output,'qemu-version',[args.qemu,'--version'],commands).decode();assert '10.0.13' in version
        report.update(source_inputs=sources,tools=tools,commands=commands);save()
        for name,case in CASES.items():report['variants'][name]=build_variant(output/name,name,case,original);save()
        frozen=time.monotonic_ns();assert frozen>original['image_frozen_monotonic_ns']
        assert all(frozen>v['executable']['image_frozen_monotonic_ns'] for v in report['variants'].values())
        report['all_images_frozen_monotonic_ns']=frozen
        user=support.user_program(output/'program',frozen,'a');fixture=support.make_disk(output/'disk',user,1024,frozen)
        report.update(program=user,fixture=fixture,fixture_created_after_all_images_frozen=True);save()
        for name,candidate in report['variants'].items():
            for board in ('pc','q35'):
                directory=output/(name+'-'+board);directory.mkdir();row=dict(variant=name,board=board,status='FAIL');report['results'].append(row);save()
                machine=support.run_machine(directory,board,64,args.qemu,candidate,fixture,readonly=True)
                row['machine']=machine;save();row['observations']=observe(directory,candidate,fixture,machine,CASES[name])
                row['status']='PASS';support.write_json(directory/'observations.json',row['observations']);save()
        support.runtime.verify_runtime(args.runtime_report)
        assert identity(args.runtime_report)==report['runtime_report']
        assert {str(path.relative_to(ROOT)):identity(path) for path in inputs}==sources
        for row in tools.values():assert identity(row['path'])==row
        for name,candidate in report['variants'].items():
            linked=candidate['executable']
            assert selected_runtime.native.linked_binding(original['native'],linked['linked']['path'],linked['image']['path'])==linked['executable_binding']
            assert support.runtime.physical_binding(linked['linked']['path'])==candidate['physical_binding']
            assert bind_variant(original,linked,candidate['physical_binding'],CASES[name])==candidate['argument_binding']
            for field in ('linked','image','observer','linker'):assert identity(linked[field]['path'])==linked[field]
            assert identity(candidate['caller_source']['path'])==candidate['caller_source']
        assert len(report['results'])==4 and all(row['status']=='PASS' for row in report['results'])
        report.update(status='PASS',actual_guest_executions=4,actual_native_retirement_calls=6,native_successes=2,
            native_refusals=4,native_statuses_exercised=[0,6,17],unchanged_native_object_count=len(original['native']['object_paths']),
            actual_syscalls=0,completed_returns=0,actual_user_page_allocations=24,actual_page_frees=0,
            initialized_code_data_bytes_compared=81920,opaque_stack_pages=4,
            original_runtime_reverified=True,all_sources_tools_and_images_reread=True,artifact_manifest=artifact_manifest(output))
    except BaseException as error:report['error']=repr(error);raise
    finally:save()
    print(json.dumps({k:report[k] for k in ('status','actual_guest_executions','actual_native_retirement_calls','native_successes','native_refusals','unchanged_native_object_count')},sort_keys=True))

if __name__=='__main__':main()

