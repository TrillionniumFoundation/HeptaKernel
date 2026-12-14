#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the owned-page terminal in finite resident PC/Q35 fixtures.

The ordinary native planner authenticates each original owner snapshot before
isolated refusal fixtures alter one contract field. An independent interval
model supplies every expected plan byte. The privileged terminal runs only in
the guest; complete guarded roots and physical pages are observed before and
after entry. No whole-kernel or full Linux acceptance is claimed.
"""
from __future__ import annotations
import argparse
import collections
import ctypes as C
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Terminal qualification requires Python assertions')
import disk_init_usercopy_plan_build_support as planner_build
import disk_init_usercopy_transfer_build_support as transfer_build
import test_disk_init_usercopy_plan as reference
import test_disk_init_stop_report as image_binding
from test_x86_virtio_blk_legacy import QEMU_SHA256
ROOT=Path(__file__).resolve().parents[1]
BOOT=ROOT/'tests/fixtures/disk_init_usercopy_transfer.S'
LINKER=ROOT/'tests/fixtures/disk_init_usercopy_transfer.ld'
PAGE,U64,NX=reference.PAGE,reference.U64,reference.NX
OWNERS,PLAN,STAGE,TABLES=0x280000,0x2b0000,0x2c0000,0x200000
# Independent public-profile limits; never derive the oracle from native code.
KERNEL_START,KERNEL_END=0x100000,0x5df000
sha,identity=transfer_build.sha,transfer_build.identity
get,put,edited=reference.get,reference.store,reference.edited
SENTINELS=(0x1032547698badcfe,0x0123456789abcdef,0xfedcba9876543210,
           0x8877665544332211,0x55aa55aa55aa55aa,0xaa55aa55aa55aa55)


def write_json(path,value):
    Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')


def source_paths():
    modules=(reference,reference.coordinator,reference.ownership,
             reference.policy,image_binding,image_binding.support)
    return sorted(set(planner_build.source_paths())|set(transfer_build.source_paths())|
        {Path(__file__).resolve(),BOOT,LINKER,ROOT/'tests/test_x86_virtio_blk_legacy.py',
         *(Path(module.__file__).resolve() for module in modules)})


def pattern(address,size,salt=0):
    # Address-derived bytes agree in overlapping guards of adjacent pages.
    return bytes(((p*37)^(p>>7)^(p>>13)^salt)&255 for p in range(address,address+size))


def tables_for(owners):
    state=reference.owner_model(owners);assert state is not None
    table=bytearray(6*PAGE)
    for offset,word in ((0,0x201007),(256*8,0x201003),(PAGE,0x202007),
                       (PAGE+8,0x204007),(4*PAGE,0x205007),
                       (4*PAGE+8,OWNERS+32768+get(owners,280)*PAGE+7)):
        put(table,offset,word)
    for index in range(512):put(table,2*PAGE+index*8,index*0x200000|0x83)
    for index,slot in enumerate((2,0,4,5,6,7)):
        put(table,5*PAGE+slot*8,state['initial'][index]|(5 if slot==0 else NX|7))
    return bytes(table)


def cases():
    empty=reference.fixture(fragmented=True,seed=17)
    dense=reference.transition(empty,reference.policy.admit(length=3*PAGE))
    state=reference.owner_model(dense)
    assert state['anonymous'][2]!=state['anonymous'][1]+PAGE
    cross=reference.ANON+2*PAGE-7
    partial=reference.transition(dense,reference.policy.admit(10,reference.ANON+2*PAGE,PAGE,prot=1))
    result=[]
    def add(name,owners=dense,address=cross,count=PAGE,direction=1,
            status=None,mutation=None,arguments=None,flags=0,control=False):
        result.append(dict(name=name,owners=owners,request=reference.request(address,count,direction),
            status=status,mutation=mutation,arguments=arguments or {},flags=flags,control=control))
    add('noncontiguous-to-user')
    add('noncontiguous-from-user',direction=0)
    add('initial-data-cross-page',owners=empty,address=reference.INITIAL+5*PAGE-1,count=PAGE)
    add('initial-code-read-tail',owners=empty,address=reference.INITIAL+PAGE-7,count=8,direction=0)
    add('second-readonly-partial-prefix',owners=partial)
    add('positive-zero-prefix',owners=empty,address=reference.INITIAL,count=31)
    add('zero-count-noncanonical',address=U64,count=0)
    add('ad-only-accepted',mutation='ad')
    add('stale-plan-generation',status=-5,mutation='generation')
    add('stale-book-generation',status=-5,mutation='book-generation')
    add('active-parity-mismatch',status=-5,mutation='active')
    add('unused-record-nonzero',address=reference.ANON,count=31,status=-22,mutation='unused')
    add('invalid-direction',status=-22,mutation='direction')
    add('count-over-stage',status=-22,mutation='count')
    add('second-segment-offset',status=-22,mutation='second-offset')
    add('expected-pte-ad-not-cleared',status=-5,mutation='expected-ad')
    add('second-book-frame-mismatch',status=-5,mutation='second-book')
    add('second-pte-mismatch-prevents-first-store',status=-5,mutation='second-pte')
    add('initial-claim-mismatch',owners=empty,address=reference.INITIAL+4*PAGE+3,count=31,status=-5,mutation='initial-claim')
    add('initial-actual-pte-mismatch',owners=empty,address=reference.INITIAL+4*PAGE+3,count=31,status=-5,mutation='initial-pte')
    add('declared-cr3-mismatch',status=-5,mutation='cr3')
    add('high-parent-flags-mismatch',status=-5,mutation='parent')
    add('supervisor-identity-flags-mismatch',status=-5,mutation='identity')
    add('stage-length',status=-22,arguments={'ARG_STAGE_BYTES':PAGE-1})
    add('stage-alignment',status=-22,arguments={'ARG_STAGE':STAGE+1})
    add('stage-alias-plan',status=-22,arguments={'ARG_STAGE':PLAN})
    # Preserve the old boundary input: the expanded literal range admits it,
    # then the narrower declared fixture image refuses it during context checks.
    add('stage-declared-image-end',status=-5,arguments={'ARG_STAGE':0x3feffc})
    add('stage-literal-last-fit',status=-5,arguments={'ARG_STAGE':KERNEL_END-PAGE})
    add('stage-numeric-end',status=-22,arguments={'ARG_STAGE':KERNEL_END-PAGE+4})
    add('owner-length',status=-22,arguments={'ARG_OWNERS_BYTES':65599})
    add('if-set',status=-16,flags=0x200)
    add('df-set',status=-16,flags=0x400)
    add('flags-precede-shape',status=-16,flags=0x600,arguments={'ARG_STAGE_BYTES':0})
    add('negative-observer-tail-control',address=reference.ANON,count=31,direction=0,control=True)
    assert len({row['name'] for row in result})==len(result)
    return result


def mutate(case,plan):
    owners=case['owners'];tables=tables_for(owners)
    active=32768+get(owners,280)*PAGE;name=case['mutation']
    if name=='ad':
        for index in (1,2):owners=edited(owners,active+index*8,get(owners,active+index*8)|0x60)
        for offset in (0,256*8,PAGE,PAGE+8,4*PAGE,4*PAGE+8):tables=edited(tables,offset,get(tables,offset)|0x20)
    elif name=='generation':plan=edited(plan,56,get(plan,56)+1)
    elif name=='book-generation':owners=edited(owners,8208,get(owners,8208)+1)
    elif name=='active':owners=edited(owners,280,1-get(owners,280))
    elif name=='unused':plan=edited(plan,128,1)
    elif name=='direction':plan=edited(plan,16,2)
    elif name=='count':plan=edited(plan,32,PAGE+1)
    elif name=='second-offset':plan=edited(plan,144,1)
    elif name=='expected-ad':plan=edited(plan,120,get(plan,120)|0x20)
    elif name=='second-book':owners=edited(owners,8224+16,get(owners,8224+8))
    elif name=='second-pte':owners=edited(owners,active+16,get(owners,active+16)^2)
    elif name=='initial-claim':owners=edited(owners,53440+16,get(owners,53440+24))
    elif name=='initial-pte':tables=edited(tables,5*PAGE+4*8,get(tables,5*PAGE+4*8)^2)
    elif name=='cr3':
        for offset,value in ((32,0x210000),(40,0x211000),(48,0x212000),(56,0x214000)):
            owners=edited(owners,offset,value)
    elif name=='parent':tables=edited(tables,256*8,get(tables,256*8)|4)
    elif name=='identity':tables=edited(tables,2*PAGE+6*8,get(tables,2*PAGE+6*8)|4)
    else:assert name is None,name
    return plan,owners,tables


def planner_entry(library,case):
    expected=reference.model(case['request'],case['owners'],bytes(192));assert expected['status']==0
    inputs=[case['request'],case['owners'],bytes(192)]
    roots=[reference.Buffer(data,guard) for data,guard in zip(inputs,(0x93,0xa1,0xb7))]
    fn=getattr(library,planner_build.EXPORT)
    fn.argtypes=[C.c_void_p,C.c_uint64]*3;fn.restype=C.c_uint64
    status=fn(*[word for root in roots for word in (root.address,len(root.data))])
    assert status==0 and [root.read() for root in roots]==inputs[:2]+[expected['output']]
    return expected


def payloads(case,plan):
    plan,owners,tables=mutate(case,plan)
    state=reference.owner_model(case['owners'])
    frames=sorted(set(state['initial'])|{pa for pa in state['anonymous'] if pa})
    roots=[('plan',PLAN-32,b'\x93'*32+plan+b'\x93'*32),
           ('owners',OWNERS-32,b'\xa1'*32+owners+b'\xa1'*32),
           ('stage',STAGE-32,b'\xb7'*32+pattern(STAGE,PAGE,0x5a)+b'\xb7'*32),
           ('tables',TABLES,tables)]
    roots+=[('physical-'+str(index),pa-32,pattern(pa-32,PAGE+64,0x39)) for index,pa in enumerate(frames)]
    return roots


def expected_roots(case,roots,plan):
    expected=[bytearray(data) for _,_,data in roots]
    status=case['status'] if case['status'] is not None else plan['prefix']
    if status<0:return status,list(map(bytes,expected))
    physical={address+index:value for _,address,data in roots[4:] for index,value in enumerate(data)}
    stage=expected[2]
    for _,pa,offset,count,prefix,*_ in plan['segments']:
        for index in range(count):
            if get(case['request'],16):physical[pa+offset+index]=stage[32+prefix+index]
            else:stage[32+prefix+index]=physical[pa+offset+index]
    for index,(_,address,data) in enumerate(roots[4:],4):
        expected[index][:]=bytes(physical[p] for p in range(address,address+len(data)))
    return status,list(map(bytes,expected))


def compare_tables(actual,expected):
    assert len(actual)==len(expected)==6*PAGE
    parents={0,256*8,PAGE,PAGE+8,4*PAGE,4*PAGE+8}
    leaves={2*PAGE+i*8 for i in range(512)}|{5*PAGE+i*8 for i in (0,2,4,5,6,7)}
    for offset in range(0,len(actual),8):
        seen,wanted=get(actual,offset),get(expected,offset)
        mask=0x20 if offset in parents else 0x60 if offset in leaves else 0
        assert seen&~mask==wanted&~mask,('page-table-word',offset,seen,wanted)
        assert seen&wanted&mask==wanted&mask,('page-table-ad-cleared',offset)


def observe(raw,index,case,roots,plan,stack_top):
    total=sum(len(data) for _,_,data in roots)
    assert len(raw)==16+total*2+96+8,('stream-length',len(raw))
    assert raw[:16]==b'HKUCT001'+struct.pack('<Q',index) and raw[-8:]==b'HKUCTEND'
    status,expected=expected_roots(case,roots,plan)
    record=struct.unpack_from('<12Q',raw,16+total)
    assert record[0]==status&U64,('return',reference.coordinator.signed(record[0]),status)
    assert record[1]==stack_top and record[2:4]==(TABLES,TABLES),('rsp-cr3',record[1:4])
    assert record[4]&0x600==case['flags'],('if-df',record[4])
    assert record[5:11]==SENTINELS,('callee-save',record[5:11])
    assert record[11]==1,('entry-count',record[11])
    before_at,after_at=16,16+total+96;rows=[]
    for (name,address,initial),wanted in zip(roots,expected):
        before,after=raw[before_at:before_at+len(initial)],raw[after_at:after_at+len(initial)]
        if name=='tables':
            compare_tables(before,initial);compare_tables(after,initial);compare_tables(after,before)
        else:
            assert before==initial,('initial-root',name)
            assert after==wanted,('complete-root',name)
        rows.append(dict(name=name,address=address,bytes=len(initial),before_stream_offset=before_at,
            after_stream_offset=after_at,before_sha256=sha(before),after_sha256=sha(after),expected_sha256=sha(wanted)))
        before_at+=len(initial);after_at+=len(initial)
    return dict(status=status,record=list(record),roots=rows,complete_root_bytes_compared=total*2,
        all_data_and_guards_compared=True,all_callee_saved_registers_preserved=True,cr3_and_rsp_preserved=True,
        page_table_difference_policy='hardware may only set A on present parents, A/D on leaves')


def run_command(directory,name,argv,commands,*,expected=0):
    argv=list(map(str,argv))
    completed=subprocess.run(argv,cwd=directory,capture_output=True,timeout=45)
    for stream in ('stdout','stderr'):(directory/(name+'.'+stream)).write_bytes(getattr(completed,stream))
    commands.append(dict(argv=argv,cwd=str(directory),returncode=completed.returncode,
        stdout_sha256=sha(completed.stdout),stderr_sha256=sha(completed.stderr)))
    write_json(directory/'commands.json',commands)
    assert completed.returncode==expected,(name,completed.returncode,completed.stderr[:512])
    return completed.stdout


def prepare(directory,index,case,roots,subject,tools):
    directory.mkdir()
    arguments=dict(ARG_PLAN=PLAN,ARG_PLAN_BYTES=192,ARG_OWNERS=OWNERS,
        ARG_OWNERS_BYTES=65600,ARG_STAGE=STAGE,ARG_STAGE_BYTES=PAGE)
    arguments.update(case['arguments'])
    defines=dict(arguments,CASE_INDEX=index,PHYSICAL_COUNT=len(roots)-4,OBSERVED_ROOT_COUNT=len(roots),
        INPUT_IF=int(bool(case['flags']&0x200)),INPUT_DF=int(bool(case['flags']&0x400)),
        CONTROL_CORRUPT_TAIL=int(case['control']))
    (directory/'case.inc').write_text(''.join('#define '+name+' '+str(value)+'\n' for name,value in defines.items()))
    lines=['.align 8','physical_initializers:']
    for ordinal,(name,address,data) in enumerate(roots[4:]):
        lines.append(f'.quad {address}, {len(data)}, physical_payload_{ordinal}')
    lines+=['observed_roots:']+[f'.quad {address}, {len(data)}' for _,address,data in roots]
    for ordinal,(name,_,_) in enumerate(roots[4:]):
        lines+=[f'physical_payload_{ordinal}:',f'.incbin "{name}.bin"']
    (directory/'payloads.inc').write_text('\n'.join(lines)+'\n')
    for name,_,data in roots:(directory/(name+'.bin')).write_bytes(data)
    commands=[]
    run_command(directory,'assemble',[tools['cc'],'-m64','-c','-nostdlib','-fno-pie',
        '-I',directory,BOOT,'-o','observer.o'],commands)
    run_command(directory,'link',[tools['ld'],'-nostdlib','-z','noexecstack','-z','max-page-size=0x1000',
        '-T',LINKER,'-o','guest.elf','observer.o',subject],commands)
    run_command(directory,'convert',[tools['objcopy'],'-O','elf32-i386','guest.elf','guest32.elf'],commands)
    linked,converted=(directory/'guest.elf').read_bytes(),(directory/'guest32.elf').read_bytes()
    binding=image_binding.binding(subject.read_bytes(),linked,converted)
    stack_top=image_binding.elf(linked)['symbols']['stack_top']['value']
    return commands,binding,stack_top


def negative_oracles(raw,index,case,roots,plan,stack_top):
    total=sum(len(data) for _,_,data in roots);status_at=16+total;after=status_at+96
    offsets=dict(return_status=status_at,callee_save=status_at+40,cr3=status_at+24,entry_count=status_at+88,
        plan_guard=after,owner_root=after+len(roots[0][2])+96,
        stage_tail=after+sum(len(row[2]) for row in roots[:2])+32+PAGE-1,
        physical_byte=after+sum(len(row[2]) for row in roots[:4])+32)
    controls=[]
    for name,offset in offsets.items():
        changed=bytearray(raw);changed[offset]^=1
        try:observe(bytes(changed),index,case,roots,plan,stack_top)
        except AssertionError as error:
            controls.append(dict(name=name,byte_offset=offset,detected=True,reason=str(error)))
        else:raise AssertionError(('negative-observer-not-detected',name))
    return controls


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('output','transfer-report','qemu','qemu-binary'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--planner-report',type=Path)
    parser.add_argument('--core-compiler',type=Path)
    parser.add_argument('--views-compiler-dir',type=Path)
    parser.add_argument('--disjoint-compiler-dir',type=Path)
    parser.add_argument('--machines',nargs='+',choices=('pc','q35'),default=['pc','q35'])
    parser.add_argument('--case',action='append',default=[])
    args=parser.parse_args();output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-usercopy-transfer-qualification.v1',
        status='FAIL',output=str(output),results=[],counts={},full_linux_acceptance='HOLD',
        default_runtime_integration_qualified=False,privileged_success_executed_on_host=False,
        full_campaign=not args.case,fixture_scope='resident single BSP identity mapping, finite synthetic owners and plans')
    try:
        original=json.loads(args.transfer_report.read_bytes());transfer_build.verify(original)
        assert original['binding']['contract']['literal_kernel_range']==[KERNEL_START,KERNEL_END], \
            'Update the independent boundary fixtures when the public profile changes'
        subject=Path(original['standalone']['usercopy_transfer']['native']['path'])
        report['transfer_build']=identity(args.transfer_report);report['subject']=identity(subject)
        sources={str(path.relative_to(ROOT)):identity(path) for path in source_paths()};report['sources']=sources
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            data=(ROOT/name).read_bytes();assert sha(data)==row['sha256'];target.write_bytes(data)
        tools={name:Path(shutil.which(name)).resolve() for name in ('cc','ld','objcopy')}
        report['tools']={name:identity(path) for name,path in tools.items()}
        report['tools'].update(qemu=identity(args.qemu),qemu_binary=identity(args.qemu_binary),
            python=identity(Path(sys.executable).resolve()))
        assert report['tools']['qemu_binary']['sha256']==QEMU_SHA256
        planner=json.loads(args.planner_report.read_bytes()) if args.planner_report else planner_build.build(output/'planner-build',args)
        planner_build.verify(planner);report['planner_build']=planner
        library=C.CDLL(planner['shared_library']['path'])
        parsed=image_binding.elf(Path(planner['shared_library']['path']).read_bytes())
        fn=getattr(library,planner_build.EXPORT);section=parsed['sections']['.text']
        base=C.cast(fn,C.c_void_p).value-parsed['symbols'][planner_build.EXPORT]['value']+section['address']
        assert C.string_at(base,section['size'])==section['data']
        report['loaded_planner_text']=dict(bytes=section['size'],sha256=sha(section['data']))
        counts=collections.Counter();rows=cases()
        if args.case:
            rows=[row for row in rows if row['name'] in args.case]
            assert {row['name'] for row in rows}==set(args.case)
        for index,case in enumerate(rows):
            plan=planner_entry(library,case);counts['ordinary_planner_entries']+=1
            roots=payloads(case,plan['output']);directory=output/case['name']
            commands,bound,stack_top=prepare(directory,index,case,roots,subject,tools)
            expected_status,expected=expected_roots(case,roots,plan)
            for (name,_,_),data in zip(roots,expected):(directory/(name+'.expected.bin')).write_bytes(data)
            (directory/'original-request.bin').write_bytes(case['request'])
            (directory/'original-owners.bin').write_bytes(case['owners'])
            (directory/'original-plan.bin').write_bytes(plan['output'])
            item=dict(index=index,name=case['name'],fixture_negative_control=case['control'],
                expected_status=expected_status,plan_prefix=plan['prefix'],plan_segments=plan['segments'],binding=bound,machines=[])
            for machine in args.machines:
                raw=run_command(directory,'qemu-'+machine,[args.qemu.resolve(),'-machine',machine+',accel=tcg',
                    '-cpu','qemu64','-smp','1','-m','64M','-display','none','-serial','none','-monitor','none','-no-reboot',
                    '-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-debugcon','stdio',
                    '-global','isa-debugcon.iobase=0xe9','-kernel',directory/'guest32.elf'],commands,expected=33)
                counts['actual_guest_entries']+=1
                if case['control']:
                    try:observe(raw,index,case,roots,plan,stack_top)
                    except AssertionError as error:
                        assert error.args==(('complete-root','stage'),),error
                        result=dict(machine=machine,negative_control_detected=True,reason=str(error))
                        counts['guest_negative_controls_detected']+=1
                    else:raise AssertionError('Guest observer tail control was not detected')
                else:
                    result=dict(machine=machine,**observe(raw,index,case,roots,plan,stack_top))
                    counts['terminal_successes' if expected_status>=0 else 'terminal_refusals']+=1
                    counts['complete_root_bytes_compared']+=result['complete_root_bytes_compared']
                    result['negative_oracles']=negative_oracles(raw,index,case,roots,plan,stack_top)
                    counts['offline_negative_controls_detected']+=len(result['negative_oracles'])
                result['observation']=identity(directory/('qemu-'+machine+'.stdout'))
                item['machines'].append(result)
            item['artifacts']={path.name:identity(path) for path in sorted(directory.iterdir()) if path.is_file()}
            report['results'].append(item);report['counts']=dict(counts);write_json(output/'report.json',report)
            print(case['name']+': '+str(expected_status),flush=True)
        assert C.string_at(base,section['size'])==section['data']
        transfer_build.verify(original);planner_build.verify(planner)
        assert sources=={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for row in report['tools'].values():assert identity(row['path'])==row
        report.update(status='PASS',all_native_and_loaded_text_unchanged=True,sources_and_tools_reread=True,
            expected_results_derived_from_native_subject=False,complete_before_and_after_roots_retained=True,
            no_data_store_before_any_selected_mapping_refusal=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    print(json.dumps(dict(status=report['status'],output=str(output),counts=report['counts']),sort_keys=True))


if __name__=='__main__':main()
