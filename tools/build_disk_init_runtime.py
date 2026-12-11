#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build and verify fixed disk-init runtime without a user program or QEMU."""
from __future__ import annotations
import argparse,json,re,struct,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Native runtime verification requires Python assertions; disable -O and PYTHONOPTIMIZE')
PACKAGE_ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(PACKAGE_ROOT/'tests'))
import disk_init_prepare_build_support as native
ROOT=native.ROOT
from test_x86_virtio_blk_legacy import artifact_manifest,command,executable
BOOT=PACKAGE_ROOT/'arch/x86_64/disk_init_boot.S'
LINKER=PACKAGE_ROOT/'arch/x86_64/disk_init_boot.ld'
WRAPPER=ROOT/'tools/ensure_disk_init_runtime.py'
sha,identity,elf=native.sha,native.identity,native.image_elf
COMPILERS=('core-compiler','kernel-compiler-dir','views-compiler-dir','subviews-compiler-dir','disjoint-compiler-dir','capture-compiler-dir','user-frame-compiler-dir')
CALLS={name:symbol for name,symbol in native.EXPORTS.items() if name in ('memory','snapshot','parser','prepare','gs','setup','enter','bridge','adapter')}
CALLS['import']='ext2_vfs_import'
RESERVATIONS=(('kernel-image',None,None),('dma',0x3ff000,0x40a000),('device-context',0x4ff000,0x501000),('snapshot',0x7ff000,0xc01000))
def write_json(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def source_paths():return sorted(set(native.source_paths())|{Path(__file__).resolve(),BOOT,LINKER,WRAPPER,ROOT/'tests/test_x86_virtio_blk_legacy.py'})
ROOTS=(('gdt',72,'mutable'),('boot_request',32,'request'),('runtime_state',256,'mutable'),
 ('bridge_context',13536,'mutable'),('pml4',24576,'page-tables'),
 ('idt',4096,'descriptor-table'),('prepare_work',98304,'prepared-pages-and-scratch'),('user_first',8192,'copy-window'),('boot_work',16384,'boot-work'),
 ('tss',104,'descriptor-table'),('boot_stack',262144,'stack'),('fault_stack',16384,'stack'),
 ('syscall_stack',262144,'stack'),('gs_descriptor',16,'mutable'),('saved',128,'mutable'),
 ('adapter_request',16,'request'),('captured_frame',8,'mutable'),('initial_frame',160,'request'),
 ('fault_record',256,'mutable'),('prepare_call_record',80,'mutable'),('file_stat',48,'mutable'),('elf_file',65536,'readonly-image-staging'),
 ('exec_stat_request',41,'readonly'),('exec_read_request',41,'readonly'),
 ('prepare_request',32,'readonly'),('trap_table',2048,'readonly'))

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
    for n in ('pml4','pdpt','kernel_pd','copy_pt','user_pd','user_pt','idt','user_page','user_data','user_stack','user_first','user_second','boot_work','prepare_work'):
        assert symbols[n]%4096==0,n
    assert symbols['initial_frame']%16==0
    assert symbols['saved']%16==0 and symbols['gs_descriptor']%16==0
    assert symbols['user_pt']==symbols['pml4']+5*4096
    assert symbols['user_second']==symbols['user_first']+4096
    assert symbols['prepare_work_end']-symbols['prepare_work']==98304
    children=[]
    for name,field in (('user_page','code'),('user_data','data'),('user_stack','stack')):
        offset,size=native.load_abi()['work_layout']['regions'][field]
        assert symbols[name]==symbols['prepare_work']+offset
        children.append(dict(name=name,start=symbols[name],bytes=size,owner='prepare_work',work_offset=offset))
    assert symbols['prepare_call_return']<symbols['prepared_user_mapping_site']<symbols['prepared_user_mapping_return']<symbols['enter_call_site']
    for n,size in (('boot',262144),('fault',16384),('syscall',262144)):
        assert symbols[n+'_top']-symbols[n+'_stack']==size and symbols[n+'_top']%16==0
    for n,offset in (('namespace',0),('packet',96),('arena',320),('state',4512)):
        assert symbols[n]==symbols['bridge_context']+offset
    assert '.user' not in image['sections']
    return dict(symbols=symbols,ownership_reservations=ranges,resident_roots=roots,
      allocated_load_segments=[{k:v for k,v in s.items() if k!='data'} for s in loads],
      all_resource_intervals_disjoint=True,all_resident_roots_disjoint=True,prepared_user_subregions=children,
      prepared_user_leaf_mapping_requires_native_success_receipt=True,
      prepare_external_views=[dict(name='image-capacity',address=symbols['elf_file'],bytes=65536),dict(name='request',address=symbols['prepare_request'],bytes=32),dict(name='work',address=symbols['prepare_work'],bytes=98304)],
      prepare_outer_roots_physically_disjoint=True,prepare_work_retained_while_output_pages_mapped=True,
      native_boot_views=[dict(name='lowmem',address=0,bytes=1048576),dict(name='extra',address=end,bytes=0x3ff000-end),dict(name='work',address=symbols['boot_work'],bytes=16384)],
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

def verify_runtime(report_or_path):
    """Read-only exact verification; stable report symlinks resolve to a revision."""
    if isinstance(report_or_path,(str,Path)):
        path=Path(report_or_path).resolve();report=json.loads(path.read_bytes())
        assert path.parent==Path(report['output']).resolve()
    else:report=report_or_path
    assert report['schema']=='heptakernel.disk-init-runtime-build.v2'
    assert report['status'] in ('BUILDING','BUILT') and report['runtime_qualified'] is False
    native.verify_build(report['native'])
    assert identity(report['native_build_report']['path'])==report['native_build_report']
    assert json.loads(Path(report['native_build_report']['path']).read_bytes())==report['native']
    for name,row in report['source_inputs'].items():
        assert identity(row['path'])==row
        assert sha((Path(report['output'])/'inputs'/name).read_bytes())==row['sha256']
    for row in report['tools'].values():assert identity(row['path'])==row
    for key in ('linked','image','observer','linker'):
        row=report['executable'][key];assert identity(row['path'])==row
    linked,image=report['executable']['linked']['path'],report['executable']['image']['path']
    assert native.linked_binding(report['native'],linked,image)==report['executable']['executable_binding']
    assert physical_binding(linked)==report['physical_binding']
    assert call_binding(linked,image,report['physical_binding']['symbols'])==report['native_call_binding']
    if 'artifact_manifest' in report:
        manifest=Path(report['artifact_manifest']['path']);raw=manifest.read_bytes()
        assert sha(raw)==report['artifact_manifest']['sha256']
        rows=json.loads(raw);assert len(rows)==report['artifact_manifest']['files']
        for name,row in rows.items():
            data=(Path(report['output'])/name).read_bytes();assert row==dict(bytes=len(data),sha256=sha(data))
    return report

def build(output,args,*,native_report=None):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-runtime-build.v2',status='BUILDING',output=str(output),
      runtime_qualified=False,full_linux_acceptance='HOLD',one_bsp_fixed_process=True,
      default_kernel_replacement=False,user_program_embedded=False,syscall_call_limit=False,
      runtime_test_result_oracle=False,user_completion_gate=False,debug_exit_port=False,
      linux_exit_qualified=False,execve_qualified=False,scheduling_qualified=False,
      closed_ordinary_graphs=[28,5,4],unified_43_object_gate_claimed=False,
      fixed_physical_page_mapping_in_assembly=True,native_fixed_elf_preparation=True,native_at_phdr_translation=True,native_entry_and_stack_receipt_used=True,
      pending_device_resources_retained_forever_on_fail_stop=True,
      preconditions=['trusted readable low Multiboot info/map metadata, disjoint from bootstrap PT_LOAD; native E820 admits separate extra metadata window before reading it',
        'bootloader has loaded the complete ELF image and established exclusive ownership of its PT_LOAD extent',
        'one BSP; no scheduling, nested callbacks or concurrent mutation of resident roots',
        'fixed two-segment ET_EXEC code4KiB/data16KiB, stack4KiB and fully mapped copy page4KiB',
        'native Multiboot/E820/reservation admission must succeed before all fixed device or DMA writes',
        'prepare work98304 remains exclusively retained while its six output pages are mapped; no reuse or clearing'])
    def save():write_json(output/'report.json',report)
    try:
        paths=source_paths();sources={(str(p.relative_to(ROOT)) if p.is_relative_to(ROOT) else 'external/'+sha(str(p).encode())[:12]+'/'+p.name):identity(p) for p in paths}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            data=Path(row['path']).read_bytes();assert sha(data)==row['sha256'];target.write_bytes(data)
        tools={name:identity(executable(name)) for name in ('cc','ld','nm','objcopy','objdump')}
        tools['python']=identity(Path(sys.executable).resolve())
        report.update(source_inputs=sources,tools=tools);save()
        if native_report is None:
            built=native.build(output/'native',args);native_report=output/'native/report.json';reused=False
        else:
            native_report=Path(native_report).resolve();built=json.loads(native_report.read_bytes());native.verify_build(built);reused=True
            for flag,key in (('core_compiler','core'),('kernel_compiler_dir','kernel'),('views_compiler_dir','views'),('subviews_compiler_dir','subviews'),('disjoint_compiler_dir','disjoint'),('capture_compiler_dir','capture'),('user_frame_compiler_dir','frame')):
                path=Path(getattr(args,flag)).resolve()
                if key!='core':path=path/'compiler-rebuilt-2'
                assert identity(path)==built['compiler_identities'][key]
        assert built['status']=='COMPILED'
        report.update(native_build_reused=reused,native_build_report=identity(native_report))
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
        assert len(built['object_paths'])==43 and len(calls)==10
        report.update(native=built,executable=linked,physical_binding=physical,native_call_binding=calls,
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
    parser.add_argument('--reuse-native-build',type=Path,help='Reuse a complete source/tool/object-verified43-object build; referenced artifacts remain verification dependencies')
    args=parser.parse_args()
    if args.verify_only:
        report=verify_runtime(args.verify_only.resolve())
        print(json.dumps(dict(status='VERIFIED',runtime_qualified=False,image=report['executable']['image'])))
        return
    if not args.output or any(getattr(args,n.replace('-','_')) is None for n in COMPILERS):
        parser.error('building requires --output and all seven compiler arguments; existing reports use --verify-only')
    for name,value in vars(args).items():
        if isinstance(value,Path):setattr(args,name,value.resolve())
    report=build(args.output,args,native_report=args.reuse_native_build)
    print(json.dumps(dict(status=report['status'],runtime_qualified=False,image=report['executable']['image'])))
if __name__=='__main__':main()
