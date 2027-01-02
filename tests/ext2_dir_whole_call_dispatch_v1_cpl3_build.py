#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Whole-call directory graph with original real-CPL3 capture and return terminals.

Twelve complete providers/callers are freshly compiled; the three original
entry objects are revalidated from their immutable preparation receipt.
"""
from __future__ import annotations
import ctypes as C
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Owned directory guest requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'tools')]
import ext2_dir_fd_owner_guest_support as fd_guest
import test_x86_ext2_dir_fd_owner as fd_runner
import ext2_dir_owned_enumeration_support as enumeration
import ext2_dir_owned_enumeration_reference as enum_reference
import test_ext2_dir_owned_field_plan_v2 as field
import disk_init_usercopy_plan_build_support as planner
import disk_init_usercopy_transfer_build_support as transfer
import ext2_dir_whole_call_dispatch_v1_build_support as caller
import author_ext2_dir_whole_call_dispatch_v1_cpl3 as cpl3_author
import ext2_dir_whole_call_reference as reference
import disk_init_syscall_start_build_support as syscall_start
import bootstrap_hia_syscall_capture as capture_compiler
import test_disk_init_usercopy_transfer as physical
import userviews_contract
import check_disk_init_boot_stack as stack

common, block, elf = fd_guest.common, fd_guest.block, fd_guest.elf
identity, sha, write_json, run_logged = common.identity, common.sha, common.write_json, common.run_logged
MASK = (1 << 64)-1
IMAGE, OWNER, SYSTEM, RAW, TABLES = 0x800000, 0x1100000, 0x280000, 0x29e000, 0x200000
OWNER_BYTES, SYSTEM_BYTES, RAW_BYTES, GUARD, STACK_BYTES = 1336192, 122880, 160, 32, 262144
CONTEXT_BYTES = SYSTEM_BYTES + RAW_BYTES
assert RAW == SYSTEM + SYSTEM_BYTES and CONTEXT_BYTES == 123040
STAGE, STAGE_BYTES = SYSTEM+66016, 4096
FIXTURE = ROOT/'tests/fixtures/ext2_dir_whole_call_dispatch_v1_cpl3.S'
LINKER = ROOT/'tests/fixtures/ext2_dir_whole_call_dispatch_v1_cpl3.ld'
ORDER = (*fd_guest.ORDER, 'enumeration', 'field', 'plan', 'ownership', 'terminal', 'copyout', 'syscall_start', 'capture', 'iret')
ORDINARY = (*fd_guest.ORDINARY, 'enumeration', 'field', 'plan', 'ownership')
EXPORTS = dict(fd_guest.original.EXPORTS, owner=list(fd_guest.ENTRIES),
    enumeration=enumeration.EXPORTS, field=field.EXPORT, plan=planner.EXPORT,
    ownership=planner.ownership.EXPORTS['ownership'], terminal=transfer.EXPORT,
    copyout=list(caller.EXPORTS), syscall_start=['native_disk_init_syscall_start'],
    capture=['native_dir_cpl3_capture'], iret=['native_dir_cpl3_iret'])
EXPORTS = {k:[v] if isinstance(v,str) else v for k,v in EXPORTS.items()}
ENTRY_EXPORTS = ['native_ext2_snapshot', *fd_guest.ENTRIES,
    'native_ext2_dir_whole_call_dispatch_v1', 'native_disk_init_syscall_start', 'native_dir_cpl3_iret']
ENTRY_LABELS = ['snapshot', 'fd_init', 'fd_open', 'fd_dispatch', 'dispatch', 'syscall_start', 'initial_iret']
SENTINELS = (0x1032547698badcfe,0x0123456789abcdef,0xfedcba9876543210,
    0x8877665544332211,0x55aa55aa55aa55aa,0xaa55aa55aa55aa55)


USER_CODE, USER_RESULTS, USER_RSP = 0x40000000, 0x40002000, 0x40002ff0
RENAMED = frozenset(('snapshot','terminal','syscall_start','capture','iret'))


def contracts():
    return dict(owner=fd_guest.owner.check_contract(), enumeration=enumeration.check_contract(),
        field=field.check_contract(), planner=planner.binding(), transfer=transfer.binding(),
        copyout=caller.source_binding(), harness=cpl3_author.check())


def source_paths():
    paths = set(fd_guest.source_paths()) | set(enumeration.source_paths()) | set(field.source_paths())
    paths |= set(planner.source_paths()) | set(transfer.source_paths()) | set(caller.source_paths())
    paths |= set(stack.source_paths()) | set(physical.source_paths()) | set(syscall_start.source_paths())
    paths |= {Path(capture_compiler.__file__).resolve(),capture_compiler.LOCK,ROOT/'tools/hia_syscall_capture_overlay.py'}
    paths |= {ROOT/'src/x86_native_syscall_dispatch.hepta',ROOT/'src/x86_iret_user.hepta'}
    paths |= set(reference.source_paths()) | set(cpl3_author.source_paths())
    paths |= {ROOT/'tests/ext2_dir_whole_call_dispatch_v1_cpl3_stack.py',
        ROOT/'tests/ext2_dir_whole_call_dispatch_v1_cpl3_cases.py'}
    paths |= {FIXTURE, LINKER, Path(__file__).resolve(),
        ROOT/'tests/test_ext2_dir_whole_call_dispatch_v1_cpl3.py',
        ROOT/'tests/ext2_dir_whole_call_dispatch_v1_cpl3_observer.py'}
    for module in tuple(sys.modules.values()):
        name = getattr(module, '__file__', None)
        if not name: continue
        path = Path(name).resolve()
        if path.is_relative_to(ROOT) and path.suffix == '.py': paths.add(path)
    return sorted(paths)


def ordinary_object(path, name):
    if name in fd_guest.ORDINARY:
        return (fd_guest.owner_object(path) if name == 'owner' else
            fd_guest.original.ordinary_object(Path(path).read_bytes(),name))
    parsed, strict = common.elf(Path(path).read_bytes()), elf(Path(path).read_bytes())
    assert strict['kind'] == 1 and strict['bits'] == 64
    records = common.abi_records(path)
    specifications = {
        'enumeration': [(2,e,[6,7,7],14,0) for e in enumeration.EXPORTS]+
            [(1,'native_ext2_dir_fd_dispatch',[6,7,7],14,1)],
        'field': [(2,field.EXPORT,[6,6,7],14,0)],
        'plan': [(2,planner.EXPORT,[6,6,7],14,0),
            (1,planner.author.IMPORT,[6,6,6],10,1)],
        'ownership': [(2,EXPORTS['ownership'][0],[6,6,6],10,0)]}[name]
    assert len(records) == len(specifications)
    assert {(r['kind'],r['name'],tuple(r['parameters']),r['effects'],r['calls']) for r in records} == {
        (k,n,tuple(p),e,c) for k,n,p,e,c in specifications}
    assert all((r['result'],r['contract'],r['register_words']) == (1,1,6) for r in records)
    assert {n for n,r in parsed['symbols'].items() if r['info']>>4 == 1} == {r['name'] for r in records}
    sections=parsed['sections'];text=sections['.text']['data']
    assert text and sections['.text']['flags'] == 6
    assert all(not s['size'] or not s['flags']&2 or n=='.text' for n,s in sections.items())
    imports={r['name']:r['calls'] for r in records if r['kind']==1}
    relocations=[]
    for section in sections.values():
        if section['type'] not in (4,9) or not section['size']: continue
        assert section['name']=='.rela.text' and section['type']==4 and section['stride']==24
        for at in range(0,section['size'],24):
            site,info,addend=struct.unpack_from('<QQq',section['data'],at)
            target=parsed['records'][info>>32]['name']
            assert target in imports and info&0xffffffff==4 and addend==-4
            assert 1<=site<=len(text)-4 and text[site-1:site+4]==b'\xe8\0\0\0\0'
            relocations.append(dict(offset=site,symbol=target,type=4,addend=-4))
    assert len({r['offset'] for r in relocations}) == len(relocations) == sum(imports.values())
    assert all(sum(r['symbol']==n for r in relocations)==c for n,c in imports.items())
    return dict(abi=records,exports=EXPORTS[name],relocations=relocations,
        original_text_bytes=len(text),original_text_sha256=sha(text),object_sha256=sha(Path(path).read_bytes()))


def compile_extra(directory,name,compiler,source):
    directory.mkdir(parents=True,exist_ok=False)
    (directory/'source.hepta').write_bytes(source)
    outputs=[run_logged(directory,'compile-'+str(i),[compiler],stdin=source,env={'PATH':''},timeout=120)
        for i in range(2)]
    assert outputs[0] == outputs[1] and outputs[0].startswith(b'\x7fELF')
    obj=directory/(name+'.o');obj.write_bytes(outputs[0])
    return dict(object=identity(obj),linked_object=identity(obj),source=identity(directory/'source.hepta'),
        compiler=identity(compiler),compile_outputs=[identity(directory/('compile-'+str(i)+'.stdout')) for i in range(2)],
        binding=ordinary_object(obj,name),identical_real_compilations=2)


def compile_graph(output,arguments):
    output.mkdir(parents=True,exist_ok=False)
    report=dict(status='COMPILING',objects={},component_reports={})
    try:
        report['contracts']=contracts()
        objects=fd_runner.compile_objects(output/'base',arguments);report['objects']=objects
        for name,source,profile in [('enumeration',enumeration.SOURCE,'disjoint'),
                ('field',field.SOURCE,'disjoint'),('plan',planner.SOURCE,'disjoint'),
                ('ownership',planner.ownership.SOURCE,'views')]:
            objects[name]=compile_extra(output/name,name,
                Path(arguments[profile+'_compiler_dir'])/'compiler-rebuilt-2',source.read_bytes())
        terminal=transfer.build(output/'terminal-build',SimpleNamespace(**arguments))
        report['component_reports']['terminal']=terminal
        t=terminal['standalone']['usercopy_transfer']
        objects['terminal']=dict(object=t['native'],linked_object=identity(t['path']),source=t['source'],
            compiler=t['compiler'],binding=t['native_binding'],identical_real_compilations=2,
            compile_outputs=[identity(Path(t['path']).parent/('compile-'+str(i)+'.stdout')) for i in range(2)])
        user=caller.build(output/'copyout-build',Path(arguments['user_views_compiler_dir']))
        report['component_reports']['copyout']=user
        objects['copyout']=dict(object=user['native'],linked_object=user['native'],source=user['compile']['source'],
            compiler=user['compiler'],binding=user['object_binding'],identical_real_compilations=2,
            compile_outputs=[r['stdout'] for r in user['compile']['runs']])
        entries,entry_report=entry_objects(arguments['entry_report'])
        objects.update(entries);report['entry_preparation']=entry_report
        assert set(objects)==set(ORDER) and len(objects)==15
        report.update(status='COMPILED',actual_subject_compilations=24,
            reused_current_cohort_entry_compilations=10,linked_object_count=15,current_cohort_total_compilations=34)
        verify_graph(report)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally: write_json(output/'report.json',report)
    return report


def verify_graph(report):
    assert report['status']=='COMPILED' and report['contracts']==contracts()
    objects=report['objects'];assert set(objects)==set(ORDER)
    entries,entry_report=entry_objects(report['entry_preparation']['report']['path'])
    assert entry_report==report['entry_preparation']
    assert all(objects[n]==r for n,r in entries.items())
    fd_runner.verify_objects({n:objects[n] for n in fd_guest.ORDER})
    transfer.verify(report['component_reports']['terminal'])
    caller.verify(report['component_reports']['copyout'])
    for name,row in objects.items():
        for field_ in ('object','linked_object','source','compiler'):
            assert identity(row[field_]['path'])==row[field_]
        raw=Path(row['object']['path']).read_bytes()
        assert len(row['compile_outputs'])==row['identical_real_compilations']==2
        assert all(identity(r['path'])==r and Path(r['path']).read_bytes()==raw for r in row['compile_outputs'])
        if name in ORDINARY: assert ordinary_object(row['object']['path'],name)==row['binding']
        elif name=='copyout': assert caller.inspect_object(raw)==row['binding']
        else:
            assert fd_guest.original.original_guest.native_binding(raw,
                Path(row['linked_object']['path']).read_bytes(),EXPORTS[name][0])==row['binding']
    records=[r for name in ORDINARY for r in common.abi_records(objects[name]['object']['path'])]
    assert len(records)==19 and sum(r['calls'] for r in records)==7
    exports=[name for names in EXPORTS.values() for name in names]
    assert len(exports)==len(set(exports)), 'duplicate graph providers'
    return userviews_contract.bind_ordinary_providers(objects['copyout']['binding'],records)


def admit_ordinary(directory,graph,gate):
    directory.mkdir(parents=True,exist_ok=False)
    write_json(directory/'gate-call.json',dict(status='RUNNING',actual_native_gate_calls=None))
    objects=graph['objects'];paths=[Path(objects[n]['object']['path']) for n in ORDINARY]
    with common.sealed_objects(paths,[objects[n]['object']['sha256'] for n in ORDINARY]) as sealed:
        payload=common.bundle(sealed['payloads']);(directory/'bundle.bin').write_bytes(payload)
        code,result,workspace,memory=common.gate_call_guarded(gate,payload)
        write_json(directory/'gate-call.json',dict(status='RETURNED',actual_native_gate_calls=1,code=code))
        (directory/'gate-output.bin').write_bytes(result);(directory/'gate-workspace.bin').write_bytes(workspace)
        common.verify_originals(paths,sealed['payloads'])
    assert code==0 and result[:8]==b'HIALVO01'
    assert struct.unpack_from('<3Q',result,8)==(9,19,7)
    order=list(struct.unpack_from('<9Q',result,32));assert sorted(order)==list(range(9))
    assert result[104:]==bytes(len(result)-104)
    positions={name:order.index(i) for i,name in enumerate(ORDINARY)}
    providers={e:n for n in ORDINARY for e in EXPORTS[n]}
    for name in ORDINARY:
        for r in common.abi_records(objects[name]['object']['path']):
            if r['kind']==1: assert positions[providers[r['name']]]<positions[name]
    write_json(directory/'gate-call.json',dict(status='PASS',actual_native_gate_calls=1,code=code))
    return dict(code=code,ordinary_objects=9,records=19,relocations=7,topology=order,
        actual_native_gate_calls=1,mixed_profile_gate_claimed=False,
        bundle=identity(directory/'bundle.bin'),output=identity(directory/'gate-output.bin'),
        workspace=identity(directory/'gate-workspace.bin'),memory=memory)


def initial_owner():
    # Bind the retained regular FD5 fixture to the case-aware owner initializer.
    return enum_reference.with_protocol_zero(fd_guest.initial_context(
        {'canonical': fd_guest.canonical()}))


def make_case(name, image_case, owners, frames, setup=()):
    assert len(owners)==65600 and reference.usercopy.owner_model(owners) is not None
    system=bytearray(fd_guest.reference.poison(SYSTEM_BYTES,71))
    system[:65600]=owners
    system[70112:79104]=bytes(8992)  # No second live canonical graph.
    system[79280:79312]=bytes(32)
    system[80320:80448]=bytes(128)
    system[reference.OUTER:reference.OUTER+128]=bytes(128)  # Fresh retained whole-call state.
    pages=reference.physical_pages(owners,salt=0x39)
    case=dict(name=name,image=image_case['image'],payload=image_case['payload'],
        image_kind=image_case['kind'],fixture_receipt=image_case['fixture_receipt'],
        raw=b'\x93'*RAW_BYTES,system=bytes(system),owner=initial_owner(),physical=pages,
        tables=physical.tables_for(owners),frames=list(frames),
        setup=[(0,0,0,0,0),(1,0,2,0,0),*setup])
    assert case['frames'] and all(len(raw)==RAW_BYTES for raw in case['frames'])
    assert all(len(row)==5 and row[0] in (0,1,2) for row in case['setup'])
    ranges=[(IMAGE-GUARD,IMAGE+len(case['image'])+GUARD),
        (OWNER-GUARD,OWNER+OWNER_BYTES+GUARD),(0x100000,0x358000),
        (0x400000,0x409000),(0x500000,0x500100)]
    assert all(0x1801000<=p<p+4096<=0x4000000 for p in pages)
    assert all(not (p<end and start<p+4096) for p in pages for start,end in ranges)
    return case


def physical_root(page, pages):
    """Observe neighboring owned bytes correctly in overlapping page guards."""
    start,end=page-GUARD,page+4096+GUARD
    raw=bytearray(reference.pattern(start,end-start,0x39))
    for address,payload in pages.items():
        lo,hi=max(start,address),min(end,address+len(payload))
        if lo<hi:raw[lo-start:hi-start]=payload[lo-address:hi-address]
    return bytes(raw)


def root_specs(case):
    return [('context',SYSTEM-GUARD,CONTEXT_BYTES+2*GUARD),
        ('owner',OWNER-GUARD,OWNER_BYTES+2*GUARD),
        ('tables',TABLES,24576),
        *[('physical-'+hex(p),p-GUARD,4096+2*GUARD) for p in sorted(case['physical'])],
        ('stack-guard',0x220000,64),('declared-end-guard',0x357000,4096)]


def write_case(directory,case):
    setup=b''.join(struct.pack('<5Q',*row) for row in case['setup'])
    roots=root_specs(case)
    inputs={'canonical.bin':fd_guest.canonical(), 'setup.bin':setup,
        'frames.bin':b''.join(case['frames']), 'tables.bin':case['tables'],
        'context.bin':b'\xa1'*GUARD+case['system']+case['raw']+b'\xa1'*GUARD}
    for i,page in enumerate(sorted(case['physical'])):
        inputs['physical-'+str(i)+'.bin']=physical_root(page,case['physical'])
    for name,raw in inputs.items():(directory/name).write_bytes(raw)
    constants=dict(IMAGE_BYTES=len(case['image']),FRAME_COUNT=len(case['frames']),
        SETUP_COUNT=len(case['setup']),PAGE_COUNT=len(case['physical']),ROOT_COUNT=len(roots),
        ROOT_DUMP_BYTES=sum(n for _,_,n in roots))
    (directory/'case.inc').write_text(''.join('.set '+name+','+str(value)+'\n' for name,value in constants.items()))
    lines=['.section .rodata,"a",@progbits','.balign 8','physical_initializers:']
    for i,page in enumerate(sorted(case['physical'])):
        lines.append('.quad %d,%d,physical_payload_%d'%(page-GUARD,4096+2*GUARD,i))
    lines+=['observed_roots:']+['.quad %d,%d'%(address,size) for _,address,size in roots]
    lines+=['.global initial_canonical,setup_plan,frame_plan',
        'initial_canonical:', '.incbin "canonical.bin"', 'setup_plan:', '.incbin "setup.bin"',
        'frame_plan:', '.incbin "frames.bin"']
    for i in range(len(case['physical'])):
        lines+=['physical_payload_'+str(i)+':','.incbin "physical-'+str(i)+'.bin"']
    for section,name in (('paging','tables.bin'),('context','context.bin')):
        lines+=['.section .'+section+',"aw",@progbits','.incbin "'+name+'"']
    lines+=['.section .end_guard,"aw",@progbits','.fill 4096,1,0xac']
    (directory/'payloads.inc').write_text('\n'.join(lines)+'\n')
    return dict(constants=constants,roots=[dict(name=n,address=a,bytes=s) for n,a,s in roots],
        input_files={name:identity(directory/name) for name in (*inputs,'case.inc','payloads.inc')})


def executable_binding(objects,linked,converted,case):
    parsed=[elf(linked),elf(converted)];assert [p['bits'] for p in parsed]==[64,32]
    observations=[];allocated=None
    wanted={e for entries in EXPORTS.values() for e in entries}
    for p,raw in zip(parsed,(linked,converted),strict=True):
        assert p['kind']==2 and p['entry']==p['symbols']['_start']['value']
        current={n:(s['address'],s['size'],s['flags'],s['type'],s['data'])
            for n,s in p['sections'].items() if s['flags']&2}
        if allocated is not None:assert allocated==current
        allocated=current
        assert not any(s['size'] for s in p['sections'].values() if s['type'] in (4,9))
        loads=[s for s in p['segments'] if s['type']==1]
        assert len(loads)==2 and all(s['address']==s['physical'] for s in loads)
        assert all(0x100000<=s['address']<s['address']+s['memory_bytes']<=0x358000 for s in loads)
        assert sorted(s['flags'] for s in loads)==[5,6]
        ordered=sorted(loads,key=lambda s:s['address'])
        assert ordered[0]['address']+ordered[0]['memory_bytes']<=ordered[1]['address']
        for s in p['sections'].values():
            if not s['flags']&2 or not s['size']:continue
            matching=[segment for segment in loads if segment['address']<=s['address'] and
                s['address']+s['size']<=segment['address']+segment['memory_bytes']]
            assert len(matching)==1;segment=matching[0]
            assert bool(s['flags']&1)==bool(segment['flags']&2)
            assert not s['flags']&4 or segment['flags']&1
            if s['type']!=8:
                offset=segment['offset']+s['address']-segment['address']
                assert offset+s['size']<=segment['offset']+segment['file_bytes']
                assert raw[offset:offset+s['size']]==s['data']
        natives={};intervals=[];ordinary_metadata=[]
        for name in ORDER:
            row=objects[name];original=common.elf(Path(row['object']['path']).read_bytes())
            code=bytearray(original['sections']['.text']['data'])
            renamed=name in RENAMED
            first='f0' if renamed else EXPORTS[name][0]
            start=p['symbols'][EXPORTS[name][0]]['value']-original['symbols'][first]['value']
            for exported in EXPORTS[name]:
                before=original['symbols']['f0' if renamed else exported]
                assert p['symbols'][exported]['value']-before['value']==start
                assert p['symbols'][exported]['size']==before['size']
            relocations=[]
            for section in original['sections'].values():
                if section['type'] not in (4,9) or not section['size']:continue
                assert not renamed and section['name']=='.rela.text' and section['type']==4
                for at in range(0,section['size'],24):
                    site,info,addend=struct.unpack_from('<QQq',section['data'],at)
                    target=original['records'][info>>32]['name']
                    assert target in wanted and info&0xffffffff==4 and addend==-4
                    assert 1<=site<=len(code)-4 and code[site-1:site+4]==b'\xe8\0\0\0\0'
                    destination=p['symbols'][target]['value'];displacement=destination-4-(start+site)
                    assert -(1<<31)<=displacement<(1<<31)
                    struct.pack_into('<i',code,site,displacement)
                    relocations.append(dict(offset=site,symbol=target,target=destination,displacement=displacement))
            assert block.section_bytes_at(p,start,len(code))==bytes(code)
            intervals.append((start,start+len(code)))
            natives[name]=dict(exports={e:p['symbols'][e]['value'] for e in EXPORTS[name]},
                text_start=start,text_bytes=len(code),text_sha256=sha(bytes(code)),relocations=relocations)
            if name in ORDINARY:ordinary_metadata.append(original['sections']['.hia.abi']['data'])
        intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
        begin,end=(p['symbols'][n]['value'] for n in ('__native_text_start','__native_text_end'))
        assert intervals[0][0]==begin and intervals[-1][1]==end
        assert p['sections']['.hia.abi']['data']==b''.join(ordinary_metadata)
        uabi=common.elf(Path(objects['copyout']['object']['path']).read_bytes())['sections']['.hia.uabi']['data']
        assert p['sections']['.hia.uabi']['data']==uabi
        sites={}
        for label,exported in zip(ENTRY_LABELS,ENTRY_EXPORTS,strict=True):
            site,after=(p['symbols'][label+suffix]['value'] for suffix in ('_call_site','_return_site'))
            call=block.section_bytes_at(p,site,5)
            assert call[0]==0xe8 and after==site+5
            assert site+5+struct.unpack_from('<i',call,1)[0]==p['symbols'][exported]['value']
            sites[label]=dict(call_site=site,return_site=after,entry=p['symbols'][exported]['value'])
        for name,address,wanted_bytes in [('paging',TABLES,case['tables']),
                ('context',SYSTEM-GUARD,b'\xa1'*GUARD+case['system']+case['raw']+b'\xa1'*GUARD),
                ('end_guard',0x357000,b'\xac'*4096)]:
            s=p['sections']['.'+name];assert s['address']==address and s['data']==wanted_bytes
        for symbol,wanted_bytes in [('initial_canonical',fd_guest.canonical()),
                ('setup_plan',b''.join(struct.pack('<5Q',*row) for row in case['setup'])),
                ('frame_plan',b''.join(case['frames']))]:
            assert block.section_bytes_at(p,p['symbols'][symbol]['value'],len(wanted_bytes))==wanted_bytes
        stack_start,stack_top=(p['symbols'][n]['value'] for n in ('stack','stack_top'))
        assert (stack_start,stack_top)==(0x220000,0x260000)
        stimulus_start,stimulus_end=(p['symbols'][n]['value'] for n in ('__stimulus_start','__stimulus_end'))
        observations.append(dict(bits=p['bits'],entry=p['entry'],native=natives,call_sites=sites,
            load_segments=loads,complete_native_text=dict(address=begin,bytes=end-begin,
                sha256=sha(block.section_bytes_at(p,begin,end-begin))),
            stimulus=dict(address=stimulus_start,bytes=stimulus_end-stimulus_start,
                sha256=sha(block.section_bytes_at(p,stimulus_start,stimulus_end-stimulus_start))),
            stack=stack_start,stack_top=stack_top))
    keys=('native','call_sites','complete_native_text','stimulus','stack','stack_top')
    assert all(observations[0][k]==observations[1][k] for k in keys)
    assert sum(len(row['relocations']) for row in observations[0]['native'].values())==12
    return dict(images=observations,**{k:observations[0][k] for k in keys},
        user_program=case['user'], capture_arguments=dict(descriptor=parsed[0]['symbols']['capture_descriptor']['value'],
        callback=parsed[0]['symbols']['capture_callback']['value'],gdt=parsed[0]['symbols']['gdt']['value'],
        kernel_stack_top=observations[0]['stack_top'],capture=parsed[0]['symbols']['native_dir_cpl3_capture']['value']),
        native_root_entry_debt=248,original_terminal_ownership_preserved=True,
        complete_allocated_sections_identical=True,full_native_text_bound=True,
        all_external_relocations_bound=12,ordinary_metadata_records=19,user_metadata_records=6,
        single_hia_dispatcher=True,supervisor_stage_dispatch_loop=False,
        mixed_profile_gate_claimed=False,cpl3_entry_qualified=False)


def link_case(directory,case,graph):
    directory.mkdir(parents=True,exist_ok=False);verify_graph(graph)
    user=compile_user(directory/'user',case)
    case=apply_user(case,user)
    inputs=write_case(directory,case)
    observer,linked,converted=(directory/n for n in ('observer.o','guest.elf','guest32.elf'))
    executable=fd_runner.executable
    run_logged(directory,'assemble',[executable('as'),'--64','-I',directory,'-o',observer,FIXTURE])
    paths=[observer]+[Path(graph['objects'][n]['linked_object']['path']) for n in ORDER]
    with common.sealed_objects(paths,[sha(p.read_bytes()) for p in paths]) as sealed:
        run_logged(directory,'link',[executable('ld'),'-nostdlib','-z','noexecstack','-z',
            'max-page-size=0x1000','-T',LINKER,'-o',linked,*sealed['paths']],pass_fds=sealed['descriptors'])
        common.verify_originals(paths,sealed['payloads'])
    run_logged(directory,'convert',[executable('objcopy'),'-O','elf32-i386',linked,converted])
    binding=executable_binding(graph['objects'],linked.read_bytes(),converted.read_bytes(),case)
    result=dict(observer=identity(observer),linked=identity(linked),image=identity(converted),user=user,
        inputs=inputs,binding=binding,image_input=dict(bytes=len(case['image']),sha256=sha(case['image'])))
    write_json(directory/'report.json',result)
    return result

# Original entry objects are byte-bound again in every complete ELF image.
def entry_objects(path):
    path=Path(path).resolve(); saved=json.loads(path.read_bytes())
    assert saved['status']=='PASS' and saved['new_privileged_host_entries']==saved['new_guest_boots']==0
    start=saved['syscall_start']; syscall_start.verify(start)
    for name,row in saved['artifacts'].items():assert identity(path.parent/name)==row
    result={}
    for name in ('capture','iret'):
        r=saved['objects'][name]
        for f in ('source','source_snapshot','compiler','object','linked_object'):assert identity(r[f]['path'])==r[f]
        source=ROOT/('src/x86_native_syscall_dispatch.hepta' if name=='capture' else 'src/x86_iret_user.hepta')
        assert source.read_bytes()==Path(r['source_snapshot']['path']).read_bytes()
        assert r['export']==EXPORTS[name][0]
        for receipt in r['compile_outputs']:
            assert identity(receipt['path'])==receipt
            assert Path(receipt['path']).read_bytes()==Path(r['object']['path']).read_bytes()
        result[name]={**r,'identical_real_compilations':2}
    r=start['caller']; raw=Path(r['raw_object']['path']); linked=Path(r['path'])
    result['syscall_start']=dict(object=identity(raw),linked_object=identity(linked),source=r['source'],
        compiler=start['compiler'],compile_outputs=[identity(raw.parent/('compile-'+str(i)+'.stdout')) for i in range(2)],
        binding=fd_guest.original.original_guest.native_binding(raw.read_bytes(),linked.read_bytes(),EXPORTS['syscall_start'][0]),
        identical_real_compilations=2)
    assert capture_compiler.validate_compiler(Path(result['capture']['compiler']['path']).parent)
    text=common.elf(Path(result['capture']['object']['path']).read_bytes())['sections']['.text']['data']
    assert sha(text)=='f6fc65e0b8d34c8e0919349adc879f4eb007f634aed8333b911f5307894685dd'
    return result,dict(report=identity(path),contents=saved)


def user_source(case):
    """Only syscall inputs and actual returned-register stores, no expected result."""
    lines=['.section .text,"ax",@progbits','.code64','.global user_start','user_start:']
    for index,raw in enumerate(case['input_frames']):
        values=dict(zip(reference.base.RAW_NAMES,struct.unpack('<20Q',raw),strict=True))
        assert values['cs']==0x43 and values['ss']==0x3b and values['flags']==0x202 and values['rsp']==USER_RSP
        lines += ['movabsq $%d,%%rsp'%USER_RSP,'pushq $0x202','popfq']
        for register in reference.base.RAW_NAMES[:15]:
            if register in ('rcx','r11'):continue
            lines.append('movabsq $%d,%%%s'%(values[register],register))
        lines += ['.global user_syscall_%d,user_after_%d'%(index,index),'user_syscall_%d:'%index,'syscall','user_after_%d:'%index]
        address=USER_RESULTS+index*160
        for offset,register in enumerate(reference.base.RAW_NAMES[:15]):lines.append('movq %%%s,%d'%(register,address+8*offset))
        lines += ['leaq user_after_%d(%%rip),%%rax'%index,'movq %%rax,%d'%(address+120),
            'movl $0,%eax','movw %cs,%ax','movq %%rax,%d'%(address+128),
            'pushfq','popq %d'%(address+136),'movq %%rsp,%d'%(address+144),
            'movl $0,%eax','movw %ss,%ax','movq %%rax,%d'%(address+152)]
    values=dict(zip(reference.base.RAW_NAMES,struct.unpack('<20Q',finish_frame(len(case['input_frames']))),strict=True))
    lines += ['movabsq $%d,%%rsp'%USER_RSP,'pushq $0x202','popfq']
    for register in reference.base.RAW_NAMES[:15]:
        if register not in ('rcx','r11'):lines.append('movabsq $%d,%%%s'%(values[register],register))
    lines += ['.global user_finish,user_finish_after','user_finish:','syscall','user_finish_after:','ud2',
        '.section .note.GNU-stack,"",@progbits']
    return '\n'.join(lines)+'\n'


def finish_frame(count):
    return reference.raw_frame(number=0x800000000000ff00,descriptor=count,address=0,count=0)


def user_binding(case,row):
    for key in ('source','object','linked','binary'):assert identity(row[key]['path'])==row[key]
    assert Path(row['source']['path']).read_text()==user_source(case)
    parsed=elf(Path(row['linked']['path']).read_bytes())
    assert parsed['kind']==2 and parsed['bits']==64 and parsed['entry']==USER_CODE
    code=parsed['sections']['.text']
    assert code['address']==USER_CODE and 0<len(code['data'])<=4096 and code['flags']==6
    assert not any(s['size'] for s in parsed['sections'].values() if s['type'] in (4,9))
    assert Path(row['binary']['path']).read_bytes()==code['data']
    frames=[]
    for i,raw in enumerate(case['input_frames']):
        site,after=(parsed['symbols'][n+str(i)]['value'] for n in ('user_syscall_','user_after_'))
        assert after==site+2 and block.section_bytes_at(parsed,site,2)==b'\x0f\x05'
        changed=bytearray(raw);reference.put(changed,96,after);reference.put(changed,120,after);frames.append(bytes(changed))
    site=parsed['symbols']['user_finish']['value'];after=parsed['symbols']['user_finish_after']['value']
    assert after==site+2 and block.section_bytes_at(parsed,site,4)==b'\x0f\x05\x0f\x0b'
    final=bytearray(finish_frame(len(frames)));reference.put(final,96,after);reference.put(final,120,after)
    state=reference.usercopy.owner_model(case['system'][:65600]);assert state is not None
    physical_page=state['initial'][1];memory=dict(case['initial_physical']);assert physical_page in memory
    memory[physical_page]=code['data']+memory[physical_page][len(code['data']):]
    return dict(frames=frames,finish_frame=bytes(final),physical=memory,user=dict(code_page=physical_page,
        code_bytes=len(code['data']),code_sha256=sha(code['data']),
        syscall_sites=[parsed['symbols']['user_syscall_'+str(i)]['value'] for i in range(len(frames))],
        return_sites=[reference.get(raw,120) for raw in frames],finish_site=site,finish_return=after,
        user_cs=0x43,user_ss=0x3b,user_rsp=USER_RSP,observation_base=USER_RESULTS,observation_bytes=160*len(frames)))


def compile_user(directory,case):
    directory.mkdir(parents=True,exist_ok=False)
    source=directory/'user.S';source.write_text(user_source(case))
    obj,linked,binary=(directory/n for n in ('user.o','user.elf','user.bin'))
    run_logged(directory,'assemble',[fd_runner.executable('as'),'--64','-o',obj,source])
    run_logged(directory,'link',[fd_runner.executable('ld'),'-nostdlib','-Ttext',hex(USER_CODE),'-e','user_start','-o',linked,obj])
    run_logged(directory,'binary',[fd_runner.executable('objcopy'),'-O','binary','-j','.text',linked,binary])
    row={k:identity(p) for k,p in [('source',source),('object',obj),('linked',linked),('binary',binary)]}
    bound=user_binding(case,row);row['binding']=bound['user'];write_json(directory/'report.json',row)
    return row


def apply_user(case,row):
    bound=user_binding(case,row);assert row['binding']==bound['user']
    return dict(case,frames=bound['frames'],finish_frame=bound['finish_frame'],physical=bound['physical'],user=bound['user'])


def verify_user_observation_bytes(before,returned,index,case):
    """Model the actual user register stores and pushfq residue independently."""
    result={p:bytearray(v) for p,v in before.items()}
    state=reference.usercopy.owner_model(case['system'][:65600]);assert state is not None
    page=state['initial'][0];assert page in result and 0<=index<len(case['input_frames'])
    begin=USER_RESULTS-0x40002000+index*160
    assert 0<=begin<begin+160<=USER_RSP-0x40002000-8
    result[page][begin:begin+160]=returned
    struct.pack_into('<Q',result[page],USER_RSP-0x40002000-8,0x202)
    return {p:bytes(v) for p,v in result.items()}


def user_entry_stack(before,case):
    result={p:bytearray(v) for p,v in before.items()}
    state=reference.usercopy.owner_model(case['system'][:65600]);assert state is not None
    struct.pack_into('<Q',result[state['initial'][0]],USER_RSP-0x40002000-8,0x202)
    return {p:bytes(v) for p,v in result.items()}


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description='Compile twelve exact providers/caller and bind three fresh original CPL3 terminals')
    for name in ('core-compiler','views-compiler-dir','kernel-compiler-dir','disjoint-compiler-dir','user-views-compiler-dir','entry-report'):
        p.add_argument('--'+name,required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    a=p.parse_args();args={n:str(getattr(a,n).resolve()) for n in
        ('core_compiler','views_compiler_dir','kernel_compiler_dir','disjoint_compiler_dir','user_views_compiler_dir','entry_report')}
    qualifications=dict(ordinary=common.qualify(Path(args['core_compiler']),Path(args['views_compiler_dir'])),
        kernel=fd_guest.original.kernel.validate_compiler(Path(args['kernel_compiler_dir'])),
        disjoint=fd_guest.original.disjoint.validate_compiler(Path(args['disjoint_compiler_dir'])),
        user_views=caller.compiler_support.validate_compiler(Path(args['user_views_compiler_dir'])))
    result=compile_graph(a.output.resolve(),args)
    write_json(a.output.resolve()/'compiler-qualification.json',qualifications)
    print(json.dumps({k:result[k] for k in ('status','actual_subject_compilations','reused_current_cohort_entry_compilations','current_cohort_total_compilations','linked_object_count')},sort_keys=True))
