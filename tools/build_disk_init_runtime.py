#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build and verify fixed disk-init runtime without a user program or QEMU."""
from __future__ import annotations
import argparse,json,re,struct,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Native runtime verification requires Python assertions; disable -O and PYTHONOPTIMIZE')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import disk_init_memory_build_support as native
from test_x86_virtio_blk_legacy import artifact_manifest,command,executable
BOOT=ROOT/'arch/x86_64/disk_init_boot.S'
LINKER=ROOT/'arch/x86_64/disk_init_boot.ld'
WRAPPER=ROOT/'tools/ensure_disk_init_runtime.py'
sha,identity,elf=native.sha,native.identity,native.image_elf
COMPILERS=('core-compiler','kernel-compiler-dir','views-compiler-dir','subviews-compiler-dir','disjoint-compiler-dir','capture-compiler-dir','user-frame-compiler-dir')
CALLS={name:symbol for name,symbol in native.EXPORTS.items() if name in ('memory','paging','snapshot','load','layout','parser','plan','fill','stack','gs','setup','enter','bridge')}
CALLS['import']='ext2_vfs_import'
RESERVATIONS=(('kernel-image',None,None),('dma',0x3ff000,0x40a000),('device-context',0x4ff000,0x501000),('snapshot',0x7ff000,0xc01000))
def write_json(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def source_paths():return sorted(set(native.source_paths())|{Path(__file__).resolve(),BOOT,LINKER,WRAPPER,ROOT/'tests/test_x86_virtio_blk_legacy.py'})
ROOTS=(('gdt',72,'mutable'),('boot_request',32,'request'),('runtime_state',256,'mutable'),
 ('stack_request',40,'request'),('frame_bridge_context',13712,'mutable'),('pml4',24576,'page-tables'),
 ('idt',4096,'descriptor-table'),('user_page',4096,'user-code'),('user_data',16384,'user-data'),
 ('user_stack',4096,'user-stack'),('user_first',8192,'copy-window'),('boot_work',16384,'boot-work'),
 ('tss',104,'descriptor-table'),('boot_stack',262144,'stack'),('fault_stack',16384,'stack'),
 ('syscall_stack',262144,'stack'),('gs_descriptor',16,'mutable'),
 ('captured_frame',8,'mutable'),('initial_frame',160,'request'),
 ('fault_record',256,'mutable'),('file_stat',48,'mutable'),('load_reply',32,'mutable'),
 ('load_scratch',64,'mutable'),('load_plans',200,'mutable'),('plan_status',40,'mutable'),
 ('fill_receipts',80,'mutable'),('fill_status',40,'mutable'),('stack_receipt',16,'mutable'),
 ('elf_envelope',65576,'mutable'),('exec_stat_request',41,'readonly'),('exec_read_request',41,'readonly'),
 ('load_selectors',80,'readonly'),('page_targets',40,'readonly'),('trap_table',2048,'readonly'),
 ('paging_request',64,'readonly'),('paging_receipt',32,'mutable'))

def physical_binding(path):
    image=elf(Path(path).read_bytes());symbols={n:r['value'] for n,r in image['symbols'].items()}
    start,end=symbols['__kernel_start'],symbols['__kernel_end']
    assert start==0x100000 and end%4096==0 and end<=0x3ff000
    ranges=[dict(name=n,start=start if a is None else a,end=end if b is None else b) for n,a,b in RESERVATIONS]
    assert end<0x3ff000
    ranges.insert(1,dict(name='loader-extra-metadata',start=end,end=0x3ff000))
    assert all(a['end']<=b['start'] for a,b in zip(ranges,ranges[1:]))
    loads=[s for s in image['segments'] if s['type']==1]
    assert loads and all(start<=s['physical']<s['physical']+s['memory_bytes']<=end for s in loads)
    roots=[dict(name=n,start=symbols[n],end=symbols[n]+b,bytes=b,kind=k) for n,b,k in ROOTS]
    roots.append(dict(name='import_request',start=symbols['import_request'],end=symbols['import_request_end'],bytes=symbols['import_request_end']-symbols['import_request'],kind='readonly'))
    roots.sort(key=lambda r:r['start']);assert all(a['end']<=b['start'] for a,b in zip(roots,roots[1:])),roots
    for root in roots:
        owners=[s for s in loads if s['physical']<=root['start'] and root['end']<=s['physical']+s['memory_bytes']]
        assert len(owners)==1 and owners[0]['flags']==(5 if root['kind']=='readonly' else 6),(root,owners)
    for n in ('pml4','pdpt','kernel_pd','copy_pt','user_pd','user_pt','idt','user_page','user_data','user_stack','user_first','user_second','boot_work'):
        assert symbols[n]%4096==0,n
    assert symbols['initial_frame']%16==0
    assert symbols['saved']%16==0 and symbols['gs_descriptor']%16==0
    for index,name in enumerate(('pml4','pdpt','kernel_pd','copy_pt','user_pd','user_pt')):
        assert symbols[name]==symbols['pml4']+index*4096
    assert all(start<=root['start']<root['end']<=end<0x400000 for root in roots)
    assert symbols['user_second']==symbols['user_first']+4096
    assert symbols['elf_file']==symbols['elf_envelope']+40
    for n,size in (('boot',262144),('fault',16384),('syscall',262144)):
        assert symbols[n+'_top']-symbols[n+'_stack']==size and symbols[n+'_top']%16==0
    for n,offset in (('namespace',0),('packet',96),('arena',320),('state',4512)):
        assert symbols[n]==symbols['bridge_context']+offset
    assert symbols['frame_bridge_context']==symbols['bridge_context']
    assert symbols['saved']==symbols['frame_bridge_context']+13536
    assert symbols['adapter_request']==symbols['frame_bridge_context']+13664
    assert symbols['process_state']==symbols['frame_bridge_context']+13680
    assert symbols['frame_bridge_context_end']==symbols['frame_bridge_context']+13712
    assert '.user' not in image['sections']
    return dict(symbols=symbols,ownership_reservations=ranges,resident_roots=roots,
      allocated_load_segments=[{k:v for k,v in s.items() if k!='data'} for s in loads],
      all_resource_intervals_disjoint=True,all_resident_roots_disjoint=True,
      native_boot_views=[dict(name='lowmem',address=0,bytes=1048576),dict(name='extra',address=end,bytes=0x3ff000-end),dict(name='work',address=symbols['boot_work'],bytes=16384)],
      native_paging_views=[dict(name='request',address=symbols['paging_request'],bytes=64),dict(name='tables',address=symbols['pml4'],bytes=24576),dict(name='receipt',address=symbols['paging_receipt'],bytes=32)],
      native_paging_request_words=[1,start,end,symbols['pml4'],symbols['user_page'],symbols['user_data'],symbols['user_stack'],symbols['user_first']],
      publication_roots_use_unaffected_identity_below_4m=True,
      caller_low_info_map_window=[0x1000,0xa0000],extra_metadata_window=[end,0x3ff000],extra_e820_admitted_before_read=True,full_lowmem_view_is_available_ram_claimed=False,
      fixed_user_layout=dict(code=0x40000000,code_bytes=4096,stack=0x40002000,stack_bytes=4096,data=0x40004000,data_bytes=16384,copy=0x600000,copy_bytes=4096,unmapped=[0x40001000,0x40003000]),
      actual_multiboot_resource_admission_required_before_device_writes=True)

def call_binding(linked,boot,symbols):
    rows={}
    for name,target in CALLS.items():
        site,end=symbols[name+'_call_site'],symbols[name+'_call_return'];assert end==site+5
        actual=[]
        for path in (linked,boot):
            parsed=elf(Path(path).read_bytes());section=parsed['sections']['.text']
            at=site-section['address'];code=section['data'][at:at+5]
            assert len(code)==5 and code[0]==0xe8 and end+struct.unpack_from('<i',code,1)[0]==symbols[target]
            actual.append(code)
        assert actual[0]==actual[1]
        rows[name]=dict(call_site=site,return_site=end,target=symbols[target],target_symbol=target,bytes_hex=actual[0].hex(),sha256=sha(actual[0]))
    return rows

def paging_binding(linked,boot,symbols):
    """Bind physical arguments, readonly request and immediate CR3 reload.

    The native owner writes ordinary bytes only. This architecture boundary is
    qualified for the exclusive bootstrap, before devices or user execution.
    Both final image encodings must carry the same arguments and status guard.
    """
    request=struct.pack('<8Q',1,symbols['__kernel_start'],symbols['__kernel_end'],
                        symbols['pml4'],symbols['user_page'],symbols['user_data'],
                        symbols['user_stack'],symbols['user_first'])
    argument_site=symbols['paging_arguments_site'];arguments=bytearray()
    for prefix,target,immediate in (
            (b'\x48\x8d\x3d','paging_request',b'\xbe'+struct.pack('<I',64)),
            (b'\x48\x8d\x15','pml4',b'\xb9'+struct.pack('<I',24576)),
            (b'\x4c\x8d\x05','paging_receipt',b'\x41\xb9'+struct.pack('<I',32))):
        arguments.extend(prefix+struct.pack('<i',symbols[target]-(argument_site+len(arguments)+7)))
        arguments.extend(immediate)
    assert argument_site+len(arguments)==symbols['paging_call_site']
    returned=symbols['paging_call_return'];reload_site=symbols['paging_cr3_reload_site']
    guard=(b'\x89\xc0\x48\x89\x05'+struct.pack('<i',symbols['runtime_state']+31*8-(returned+9))+
           b'\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+17)))
    assert returned+len(guard)==reload_site
    reload_bytes=b'\x0f\x20\xd8\x0f\x22\xd8'
    assert symbols['paging_cr3_reload_return']==reload_site+len(reload_bytes)
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        for section_name,address,wanted in (
                ('.rodata',symbols['paging_request'],request),
                ('.text',argument_site,bytes(arguments)),
                ('.text',returned,guard),('.text',reload_site,reload_bytes)):
            section=parsed['sections'][section_name];offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,section_name,address)
    return dict(request_sha256=sha(request),request_words=list(struct.unpack('<8Q',request)),
                argument_site=argument_site,argument_bytes_hex=arguments.hex(),
                status_guard_site=returned,status_guard_bytes_hex=guard.hex(),
                cr3_reload_site=reload_site,cr3_reload_return=symbols['paging_cr3_reload_return'],
                cr3_reload_bytes_hex=reload_bytes.hex(),reload_required_before_alias_use=True,
                readonly_request_matches_actual_physical_roots=True,
                atomic_live_mapping_update_claimed=False,smp_tlb_shootdown_claimed=False)

def verify_runtime(report_or_path):
    """Read-only exact verification; stable report symlinks resolve to a revision."""
    if isinstance(report_or_path,(str,Path)):
        path=Path(report_or_path).resolve();report=json.loads(path.read_bytes())
        assert path.parent==Path(report['output']).resolve()
    else:report=report_or_path
    assert report['schema']=='heptakernel.disk-init-runtime-build.v1'
    assert report['status'] in ('BUILDING','BUILT') and report['runtime_qualified'] is False
    native.verify_build(report['native'])
    for name,row in report['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert sha((Path(report['output'])/'inputs'/name).read_bytes())==row['sha256']
    for row in report['tools'].values():assert identity(row['path'])==row
    for key in ('linked','image','observer','linker'):
        row=report['executable'][key];assert identity(row['path'])==row
    linked,image=report['executable']['linked']['path'],report['executable']['image']['path']
    assert native.linked_binding(report['native'],linked,image)==report['executable']['executable_binding']
    assert physical_binding(linked)==report['physical_binding']
    assert call_binding(linked,image,report['physical_binding']['symbols'])==report['native_call_binding']
    assert paging_binding(linked,image,report['physical_binding']['symbols'])==report['native_paging_binding']
    if 'artifact_manifest' in report:
        manifest=Path(report['artifact_manifest']['path']);raw=manifest.read_bytes()
        assert sha(raw)==report['artifact_manifest']['sha256']
        rows=json.loads(raw);assert len(rows)==report['artifact_manifest']['files']
        for name,row in rows.items():
            data=(Path(report['output'])/name).read_bytes();assert row==dict(bytes=len(data),sha256=sha(data))
    return report

def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-runtime-build.v1',status='BUILDING',output=str(output),
      runtime_qualified=False,full_linux_acceptance='HOLD',one_bsp_fixed_process=True,
      default_kernel_replacement=False,user_program_embedded=False,syscall_call_limit=False,
      runtime_test_result_oracle=False,user_completion_gate=False,debug_exit_port=False,
      linux_exit_qualified=False,native_single_process_exit=True,execve_qualified=False,scheduling_qualified=False,
      closed_ordinary_graphs=[32,6],unified_43_object_gate_claimed=False,
      fixed_page_placement_in_assembly=True,elf_layout_policy_owned_by_hia=True,
      page_table_policy_owned_by_hia=True,late_user_mapping_installation_in_assembly=False,
      native_at_phdr_and_stack_request=True,native_entry_and_stack_receipt_used=True,
      frame_sequence_owned_by_hia=True,assembly_frame_adapter_calls=0,native_linked_object_count=43,
      pending_device_resources_retained_forever_on_fail_stop=True,
      preconditions=['trusted readable low Multiboot info/map metadata, disjoint from bootstrap PT_LOAD; native E820 admits separate extra metadata window before reading it',
        'bootloader has loaded the complete ELF image and established exclusive ownership of its PT_LOAD extent',
        'one BSP; no scheduling, nested callbacks or concurrent mutation of resident roots',
        'all actors exclude modified low/high aliases throughout bytewise page publication and successful CR3 reload; active code, stack and roots use unaffected identity mappings below4MiB',
        'fixed two-segment ET_EXEC code4KiB/data16KiB, stack4KiB and fully mapped copy page4KiB',
        'native Multiboot/E820/reservation admission must succeed before all fixed device or DMA writes'])
    def save():write_json(output/'report.json',report)
    try:
        paths=source_paths();sources={str(p.relative_to(ROOT)):identity(p) for p in paths}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            data=(ROOT/name).read_bytes();assert sha(data)==row['sha256'];target.write_bytes(data)
        tools={name:identity(executable(name)) for name in ('cc','ld','nm','objcopy','objdump')}
        tools['python']=identity(Path(sys.executable).resolve())
        report.update(source_inputs=sources,tools=tools);save()
        built=native.build(output/'native',args)
        observer=output/'runtime.o';commands=[]
        command(output,'assemble',['cc','-m64','-c','-nostdlib','-fno-pie',BOOT,'-o',observer],commands)
        dis=command(output,'disassembly',['objdump','-dr',observer],commands).decode()
        undefined=command(output,'undefined',['nm','-u',observer],commands)
        wanted=set(CALLS.values())|{'native_syscall_capture','__kernel_start','__kernel_end'}
        assert {line.split()[-1].decode() for line in undefined.splitlines()}==wanted
        assert not re.search(r'\b(?:swapgs|iretq?|iretl|sysretq?|syscall)\s*$',dis,re.M)
        assert not re.search(r'\bint\s+\$0x80|\bout\s+[^\n]*\$0xf4',dis)
        for target in CALLS.values():
            assert len(re.findall(r'\bR_X86_64_PLT32\s+'+re.escape(target)+r'-',dis))==1,target
        assert all(word not in BOOT.read_text() for word in ('SCENARIO','CALL_COUNT','isa-debug-exit','.incbin'))
        linked=native.link_native(output,observer,LINKER,built)
        physical=physical_binding(linked['linked']['path'])
        calls=call_binding(linked['linked']['path'],linked['image']['path'],physical['symbols'])
        assert len(built['object_paths'])==43 and len(calls)==14
        assert 'native_vfs_syscall_frame' not in dis and 'adapt_frame' not in BOOT.read_text()
        report.update(native=built,executable=linked,physical_binding=physical,native_call_binding=calls,
                      native_paging_binding=paging_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      assembly_commands=commands,image_frozen_monotonic_ns=time.monotonic_ns())
        verify_runtime(report)
        report.update(status='BUILT',all_sources_and_tools_reread=True,artifact_manifest=artifact_manifest(output))
        verify_runtime(report)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:save()
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in COMPILERS:parser.add_argument('--'+name,type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--verify-only',type=Path)
    args=parser.parse_args()
    if args.verify_only:
        report=verify_runtime(args.verify_only.resolve())
        print(json.dumps(dict(status='VERIFIED',runtime_qualified=False,image=report['executable']['image'])))
        return
    if not args.output or any(getattr(args,n.replace('-','_')) is None for n in COMPILERS):
        parser.error('building requires --output and all seven compiler arguments; existing reports use --verify-only')
    for name,value in vars(args).items():
        if isinstance(value,Path):setattr(args,name,value.resolve())
    report=build(args.output,args)
    print(json.dumps(dict(status=report['status'],runtime_qualified=False,image=report['executable']['image'])))
if __name__=='__main__':main()
