#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict original-object composition for owner-v2, workspace leases and CPL3."""
from __future__ import annotations
import ast,json,re,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import directory_workspace327_owner_v2_adoption_build as adoption
import directory_workspace327_lease_guest_v1_support as lease_support
import default_task_domain_usercopy_plan_v1_build_support as domain_plan
import author_default_task_domain_usercopy_transfer_v1 as terminal_author
import ext2_dir_whole_call_dispatch_v1_cpl3_build as cpl3
import test_x86_ext2_dir_fd_owner as fd
import directory_workspace327_fd_guest_v1_observer as fd_observer
from hia_link_views_support import abi_records
sha,identity,elf,save=adoption.sha,adoption.identity,adoption.elf,adoption.write_json
PREFIX='directory_workspace327_fd_cpl3_guest_v1'
STRIDE=126976
QEMU_SOURCE_PATHS=(ROOT/'tools/run_disk_init_prepared_shared_vm_guest_v1.py',
 ROOT/'tools/restore_hia_qualified_qemu_v1.py',ROOT/'tests/test_x86_ext2_dir_emit.py')
OWN=('tests/'+PREFIX+'.c','tests/'+PREFIX+'.S','tests/'+PREFIX+'.ld',
 'tests/'+PREFIX+'_support.py','tests/'+PREFIX+'_stack.py',
 'tests/'+PREFIX+'_observer.py','tests/test_'+PREFIX+'.py',
 'tests/'+PREFIX+'_transport.py','tests/test_directory_workspace327_fd_cpl3_transport_v1.py')

def paths():
    found=set(adoption.source_paths())|set(domain_plan.source_paths())|set(cpl3.source_paths())
    found|=set(terminal_author.source_paths())|{ROOT/p for p in OWN}|set(QEMU_SOURCE_PATHS)
    found|={ROOT/'tests/directory_workspace327_lease_guest_v1.c',
      ROOT/'arch/x86_64/directory_workspace327_lease_guest_v1.S',
      ROOT/'tests/directory_workspace327_lease_guest_v1_observer.py',
      ROOT/'tests/test_directory_workspace327_lease_guest_v1.py'}
    return sorted(domain_plan.local_imports(found))

def geometry_binding():
    cpath=ROOT/'tests/directory_workspace327_lease_guest_v1.c';source=cpath.read_text()
    old='u8 contexts[2][122880] ALIGNED(4096);'
    new='u8 contexts[2][126976] ALIGNED(4096);'
    assert source.count(old)==1
    derived=source.replace(old,new,1);assert derived.replace(new,old,1)==source
    opath=ROOT/'tests/directory_workspace327_lease_guest_v1_observer.py';original=opath.read_text()
    assert original.count("'contexts':245760")==1 and original.count('task*122880')==6
    observer=original.replace("'contexts':245760","'contexts':253952",1).replace('task*122880','task*126976')
    assert observer.replace("'contexts':253952","'contexts':245760",1).replace('task*126976','task*122880')==original
    return derived,observer,dict(original_c=identity(cpath),original_observer=identity(opath),
      original_c_inverse_equal=True,original_observer_inverse_equal=True,
      declaration_edits=1,observer_total_extent_edits=1,observer_stride_sites=6,
      original_semantic_view_bytes=[122880,65600],new_backing_stride=STRIDE,
      c_sha256=sha(derived.encode()),observer_sha256=sha(observer.encode()))

def phase_observe(path,symbols,**kwargs):
    _,source,_=geometry_binding()
    namespace={'__name__':PREFIX+'_original_phase','__file__':str(ROOT/'tests/directory_workspace327_lease_guest_v1_observer.py')}
    exec(compile(source,namespace['__file__'],'exec'),namespace)
    return namespace['observe'](path,symbols,**kwargs)

def boot_source(inputs):
    order=('directory_image','directory_canonical','directory_user0','directory_user1')
    assert set(inputs)==set(order),'exact four immutable boot inputs required'
    source=(ROOT/'arch/x86_64/directory_workspace327_lease_guest_v1.S').read_text()
    edits=[(' guest_return:\n    movb $10,%al',
      ' guest_return:\n    movq $directory_stack_top,%rsp\n.global directory_guest_call,directory_guest_return\n'
      'directory_guest_call:\n    call directory327_fd_cpl3_main\ndirectory_guest_return:\n'
      '    movl $0x40000000,%edi\n    movl $0x43,%esi\n    movl $0x202,%edx\n'
      '    movl $0x40002ff0,%ecx\n    movl $0x3b,%r8d\n'
      '.global initial_iret_call_site,initial_iret_return_site\n'
      'initial_iret_call_site:\n    call native_dir_cpl3_iret\ninitial_iret_return_site:\n    ud2\n    movb $10,%al'),
      ('gdt:\n    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff\ngdt_pointer: .word 31',
       '.global gdt\ngdt:\n    .quad 0,0x00af9b000000ffff,0x00cf93000000ffff,0x00af9b000000ffff\n'
       '    .quad 0,0,0x00cf9b000000ffff,0x00cff3000000ffff,0x00affb000000ffff\ngdt_pointer: .word 71')]
    result=source
    for old,new in edits:assert result.count(old)==1;result=result.replace(old,new,1)
    reverse=result
    for old,new in reversed(edits):assert reverse.count(new)==1;reverse=reverse.replace(new,old,1)
    assert reverse==source
    result+='\n.pushsection .rodata,"a"\n'
    for label in order:
        path=inputs[label]
        result+='.balign 64\n.global '+label+','+label+'_end\n'+label+':\n.incbin '+json.dumps(str(path))+'\n'+label+'_end:\n'
    return result+'.popsection\n'

def compile_users(out,command):
    result={}
    for task,calls in ((0,((217,0x40004000,4096),(8,0,0),(217,0x40004000,4096))),
                       (1,((217,0x40004ff0,4096),(217,0x40004ff0,4096)))):
        d=out/('user-'+str(task));d.mkdir()
        inputs=[cpl3.reference.raw_frame(number=nr,address=address,count=count) for nr,address,count in calls]
        case={'input_frames':inputs};source=d/'user.S';source.write_text(cpl3.user_source(case))
        obj,linked,binary=(d/n for n in ('user.o','user.elf','user.bin'))
        for label,args in [('assemble',['as','--64','-o',obj,source]),
          ('link',['ld','-nostdlib','-Ttext',hex(cpl3.USER_CODE),'-e','user_start','-o',linked,obj]),
          ('binary',['objcopy','-O','binary','-j','.text',linked,binary])]:
            command('user-'+str(task)+'-'+label,args)
        parsed=elf(linked.read_bytes());code=parsed['sections']['.text']
        assert code['address']==cpl3.USER_CODE and 0<len(code['data'])<=4096 and code['flags']==6
        assert binary.read_bytes()==code['data']
        assert not any(s['type'] in (4,9) and s['size'] for s in parsed['sections'].values())
        frames=[];sites=[]
        for index,raw in enumerate(inputs):
            site=parsed['symbols']['user_syscall_'+str(index)]['value'];after=parsed['symbols']['user_after_'+str(index)]['value']
            assert after==site+2 and cpl3.block.section_bytes_at(parsed,site,2)==b'\x0f\x05'
            changed=bytearray(raw);struct.pack_into('<Q',changed,96,after);struct.pack_into('<Q',changed,120,after)
            frames.append(bytes(changed).hex());sites.append(after)
        site=parsed['symbols']['user_finish']['value'];after=parsed['symbols']['user_finish_after']['value']
        assert after==site+2 and cpl3.block.section_bytes_at(parsed,site,4)==b'\x0f\x05\x0f\x0b'
        finish=bytearray(cpl3.finish_frame(len(frames)));struct.pack_into('<Q',finish,96,after);struct.pack_into('<Q',finish,120,after)
        result[str(task)]=dict(code_path=str(binary),code_sha256=sha(binary.read_bytes()),frames=frames,
          finish=bytes(finish).hex(),return_sites=sites,finish_site=site,
          inputs=[r.hex() for r in inputs],source=identity(source),object=identity(obj),linked=identity(linked),
          binary=identity(binary),user_cs=0x43,user_ss=0x3b,user_rsp=0x40002ff0,return_store_stride=160,
          complete_source_binding=True)
    return result

def verify_users(users):
    for row in users.values():
        for k in ('source','object','linked','binary'):assert identity(row[k]['path'])==row[k]
        inputs=[bytes.fromhex(x) for x in row['inputs']]
        assert Path(row['source']['path']).read_text()==cpl3.user_source({'input_frames':inputs})
        parsed=elf(Path(row['linked']['path']).read_bytes());code=parsed['sections']['.text']['data']
        assert Path(row['code_path']).read_bytes()==code and sha(code)==row['code_sha256']
        for i,raw in enumerate(inputs):
            after=parsed['symbols']['user_after_'+str(i)]['value']
            assert after==row['return_sites'][i]
            changed=bytearray(raw);struct.pack_into('<Q',changed,96,after);struct.pack_into('<Q',changed,120,after)
            assert changed.hex()==row['frames'][i]
        after=parsed['symbols']['user_finish_after']['value'];finish=bytearray(cpl3.finish_frame(len(inputs)))
        struct.pack_into('<Q',finish,96,after);struct.pack_into('<Q',finish,120,after)
        assert finish.hex()==row['finish']

def graph(out,base,plan,entry_report,profiles,command):
    adoption.verify(base);domain_plan.verify(plan)
    assert plan['compilers']['core']==base['compilers']['core']
    assert plan['compilers']['disjoint']==base['compilers']['disjoint']
    for r in ('owner','paging'):
        matches=[v for k,v in base['objects'].items() if adoption.role_source(k)==domain_plan.role_source(r)]
        assert len(matches)==1
        assert Path(matches[0]['path']).read_bytes()==Path(plan['objects'][r]['path']).read_bytes()
    args={'core_compiler':base['compilers']['core']['path']}
    for role in ('views','disjoint','kernel'):args[role+'_compiler_dir']=str(Path(base['compilers'][role]['path']).parent)
    objs=fd.compile_objects(out/'fd',args);fd.verify_objects(objs)
    library,gate,gate_report=fd.common.make_gate(Path(args['core_compiler']),out/'fd-gate')
    fd_gate=fd.admit_objects(out/'fd-admission',objs,gate)
    extras={}
    for name,source in (('enumeration',cpl3.enumeration.SOURCE),('field',cpl3.field.SOURCE)):
        extras[name]=cpl3.compile_extra(out/name,name,Path(args['disjoint_compiler_dir'])/'compiler-rebuilt-2',source.read_bytes())
    caller=cpl3.caller.build(out/'whole-call',Path(profiles)/'user-views')
    entries,entry_binding=cpl3.entry_objects(entry_report)
    terminal_contract=terminal_author.check()
    td=out/'terminal';td.mkdir();saved=dict(commands=[])
    terminal=adoption.compile_pair(saved,td,'terminal',terminal_author.SOURCE.read_bytes(),
       base['compilers']['kernel']['path'],privileged=True)
    save(td/'compile-report.json',saved)
    rows=[]
    def add(name,path,exports,kind,native_exports=None):
        source=Path(path);linked=source
        originals=list(exports) if native_exports is None else list(native_exports)
        if originals!=list(exports):
            assert originals==['f0'] and len(exports)==1
            linked=out/(name+'-linked.o')
            command('rename-'+name,['objcopy','--redefine-sym','f0='+list(exports)[0],source,linked])
            cpl3.fd_guest.original.original_guest.native_binding(source.read_bytes(),linked.read_bytes(),list(exports)[0])
        rows.append(dict(name=name,original=identity(source),linked=identity(linked),exports=list(exports),
           native_exports=originals,kind=kind))
    for role in adoption.LINK_ORDER:add(role,base['objects'][role]['path'],adoption.ROLE_EXPORTS[role],'ordinary')
    for role in fd.support.ORDINARY:
        exports=fd.support.ENTRIES if role=='owner' else (fd.support.original.EXPORTS[role],)
        add('fd_'+role,objs[role]['object']['path'],exports,'ordinary')
    for role in ('enumeration','field'):add(role,extras[role]['object']['path'],cpl3.EXPORTS[role],'ordinary')
    for role in ('plan','vm_state'):add('domain_'+role,plan['objects'][role]['path'],domain_plan.ROLE_EXPORTS[role],'ordinary')
    for role,row in base['privileged_objects'].items():add(role,row['path'],(adoption.KERNEL_EXPORTS[role],),'kernel',('f0',))
    add('terminal',terminal['path'],('native_disk_init_usercopy',),'kernel',('f0',))
    add('copyout',caller['native']['path'],cpl3.caller.EXPORTS,'userview')
    for role,row in entries.items():
        rows.append(dict(name=role,original=row['object'],linked=row['linked_object'],exports=cpl3.EXPORTS[role],
          native_exports=['f0'],kind='capture' if role=='capture' else ('iret' if role=='iret' else 'kernel')))
    assert len(rows)==30 and sum(r['kind']=='ordinary' for r in rows)==22
    ordinary=[r for r in rows if r['kind']=='ordinary']
    records=[r for row in ordinary for r in abi_records(row['original']['path'])]
    typed=cpl3.userviews_contract.bind_ordinary_providers(caller['object_binding'],records)
    imp=[r for r in caller['object_binding']['records'] if r['name']=='native_disk_init_usercopy']
    assert len(imp)==1 and (imp[0]['parameters'],imp[0]['result'],imp[0]['effects'],imp[0]['calls'])==([6,6,7],1,30,1)
    assert terminal_contract['register_words']==6 and terminal_contract['argument']=='plan:u64,plan_bytes:u64,owners:u64,owners_bytes:u64,stage:u64,stage_bytes:u64'
    return dict(rows=rows,fd_objects=objs,fd_gate=fd_gate,fd_gate_report=gate_report,extras=extras,
       caller=caller,entries=entries,entry_binding=entry_binding,terminal=terminal,
       terminal_compile=saved,terminal_contract=terminal_contract,
       typed_ordinary_binding=typed,typed_terminal_import=imp[0],privileged_host_entries=0)

def verify_graph(g,base,plan,entry_report):
    adoption.verify(base);domain_plan.verify(plan);fd.verify_objects(g['fd_objects']);cpl3.caller.verify(g['caller'])
    assert cpl3.entry_objects(entry_report)==(g['entries'],g['entry_binding'])
    assert terminal_author.check()==g['terminal_contract']
    terminal=g['terminal'];adoption.inspect_kernel(terminal)
    assert terminal['source_sha256']==sha(terminal_author.SOURCE.read_bytes())
    assert terminal['compiler_sha256']==base['compilers']['kernel']['sha256']
    rows=g['terminal_compile']['commands'];assert len(rows)==2
    for row in rows:
        assert row['started'] and row['returncode']==0 and not row['timed_out'] and row['environment']=={'PATH':''}
        assert Path(row['stdout']['path']).read_bytes()==Path(terminal['path']).read_bytes()
    for row in g['rows']:
        assert identity(row['original']['path'])==row['original'] and identity(row['linked']['path'])==row['linked']
        if row['native_exports']!=row['exports']:
            cpl3.fd_guest.original.original_guest.native_binding(Path(row['original']['path']).read_bytes(),
              Path(row['linked']['path']).read_bytes(),row['exports'][0])
    for name,row in g['extras'].items():
        assert cpl3.ordinary_object(row['object']['path'],name)==row['binding']
        for r in row['compile_outputs']:assert Path(r['path']).read_bytes()==Path(row['object']['path']).read_bytes()
    records=[r for row in g['rows'] if row['kind']=='ordinary' for r in abi_records(row['original']['path'])]
    assert cpl3.userviews_contract.bind_ordinary_providers(g['caller']['object_binding'],records)==g['typed_ordinary_binding']

def admit(out,graph,core):
    out.mkdir()
    rows=[Path(r['original']['path']) for r in graph['rows'] if r['kind']=='ordinary']
    assert len(rows)==22
    records=[r for p in rows for r in abi_records(p)]
    relations=sum(r['calls'] for r in records if r['kind']==1)
    with adoption.unified.sealed_objects(rows,[sha(p.read_bytes()) for p in rows]) as sealed:
        lib,gate,receipt=adoption.unified.load_unified_gate(out,Path(core))
        assert receipt['object_capacity']==24 and receipt['output_bytes']==256
        payload=adoption.unified.bundle(sealed['payloads'])
        code,answer,work=adoption.unified.gate_call(gate,payload)
        assert code==0 and answer[:8]==b'HIALVO01'
        assert struct.unpack_from('<3Q',answer,8)==(22,len(records),relations)
        order=list(struct.unpack_from('<22Q',answer,32))
        assert sorted(order)==list(range(22)) and answer[208:]==bytes(48)
        providers={}
        for i,p in enumerate(rows):
            for row in abi_records(p):
                if row['kind']==2:assert row['name'] not in providers;providers[row['name']]=i
        for i,p in enumerate(rows):
            for row in abi_records(p):
                if row['kind']==1:assert order.index(providers[row['name']])<order.index(i)
        for name,raw in [('bundle.bin',payload),('gate-output.bin',answer),('gate-workspace.bin',work)]: (out/name).write_bytes(raw)
        adoption.unified.verify_originals(rows,sealed['payloads'])
    return dict(status='PASS',objects=22,records=len(records),relocations=relations,order=order,
      code=code,gate=receipt,bundle_sha256=sha(payload),output_sha256=sha(answer),workspace_sha256=sha(work),
      actual_native_gate_calls=1,privileged_objects_outside_ordinary_gate=True)

def bind(graph,image):
    parsed=elf(Path(image).read_bytes());text=parsed['sections']['.text']
    symbols={n:r['value'] for n,r in parsed['symbols'].items()};rows={};spans=[];metadata=[]
    for row in graph['rows']:
        original=elf(Path(row['original']['path']).read_bytes());section=original['sections']['.text']
        bases={symbols[b]-original['symbols'][a]['value'] for a,b in zip(row['native_exports'],row['exports'],strict=True)}
        assert len(bases)==1;start=bases.pop();expected=bytearray(section['data']);rels=[]
        relocation=original['sections'].get('.rela.text',dict(data=b'',size=0))
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            assert info&0xffffffff==4 and addend==-4 and expected[offset-1:offset+4]==b'\xe8\0\0\0\0'
            name=original['records'][info>>32]['name'];destination=symbols[name]
            displacement=destination+addend-start-offset;struct.pack_into('<i',expected,offset,displacement)
            rels.append(dict(offset=offset,name=name,target=destination,displacement=displacement))
        at=start-text['address'];assert at>=0 and at+len(expected)<=text['size']
        assert text['data'][at:at+len(expected)]==expected,(row['name'],'complete native object text')
        spans.append((start,start+len(expected)))
        rows[row['name']]=dict(start=start,end=start+len(expected),bytes=len(expected),kind=row['kind'],
          original_sha256=sha(section['data']),linked_sha256=sha(expected),relocations=rels,
          exports={name:symbols[name] for name in row['exports']})
        if row['kind']=='ordinary':metadata.append(original['sections']['.hia.abi']['data'])
        if row['kind']=='userview':assert parsed['sections']['.hia.uabi']['data']==original['sections']['.hia.uabi']['data']
    spans.sort();assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
    assert len(rows)==30 and parsed['sections']['.hia.abi']['data']==b''.join(metadata)
    assert not any(s['type'] in (4,9) and s['size'] for s in parsed['sections'].values())
    assert not {n for n,r in parsed['symbols'].items() if n and not r['section']}
    caller=cpl3.userviews_contract.linked_binding(Path(graph['caller']['native']['path']).read_bytes(),
      image,imports=cpl3.caller.IMPORTS,exports=cpl3.caller.EXPORTS)
    assert next(r for r in rows['copyout']['relocations'] if r['name']=='native_disk_init_usercopy')['target']==symbols['native_disk_init_usercopy']
    return dict(objects=rows,ordinary_objects=22,privileged_objects=7,userview_objects=1,
      full_text_binding=True,complete_original_object_texts_preserved=True,
      original_ordinary_metadata_sha256=sha(parsed['sections']['.hia.abi']['data']),
      userview=caller,all_external_rel32_calls_bound=True,privileged_host_loads=0)
