#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original-tool 13 ordinary + 3 privileged objects for a fresh adoption guest.

No privileged object is loaded on the host. The cap24 gate admits only the
ordinary graph. Final assembly, physical boot observations and caller stack
are separate, mandatory qualifications.
"""
from __future__ import annotations
import argparse,ast,hashlib,json,os,re,shutil,stat,struct,subprocess,sys,time,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import directory_workspace327_claim_retirement_build_support as ordinary
import directory_workspace327_owner_v2_alias_retire_build_support as alias
import author_directory_workspace327_lease as lease_author
from hia_link_views_support import abi_records
sha,identity,elf=ordinary.sha,ordinary.identity,ordinary.elf
disjoint,views,stack,unified=ordinary.disjoint,ordinary.views,ordinary.stack,ordinary.unified
write_json=ordinary.write_json
SCHEMA='heptakernel.directory-workspace327-owner-v2-adoption-objects.v1'
LINK_SCHEMA='heptakernel.directory-workspace327-owner-v2-adoption-ordinary-static-link.v1'
LINK_ORDER=ordinary.LINK_ORDER+('pool_pair','discover','pages','boot_memory','mmap')
ROLE_EXPORTS={**ordinary.ROLE_EXPORTS,
 'pool_pair':('native_default_task_pool_pair_init','native_default_task_pool_pair_validate'),
 'discover':('native_disk_init_pmm_discover',),'pages':('native_disk_init_pmm_pages',),
 'boot_memory':('native_disk_boot_memory',),'mmap':('boot_native_mmap',)}
ROLE_IMPORT_SITES={**ordinary.ROLE_IMPORT_SITES,
 'pool_pair':['native_disk_init_pmm_discover','native_disk_init_pmm_pages'],
 'discover':[],'pages':[],'boot_memory':['boot_native_mmap','boot_native_e820','boot_native_reservation'],'mmap':[]}
ROLE_RECORDS={**ordinary.ROLE_RECORDS,
 'pool_pair':[
 ['native_default_task_pool_pair_init',2,[6,7,7],1,14,6,0,1],
 ['native_default_task_pool_pair_validate',2,[6,6,7],1,14,6,0,1],
 ['native_disk_init_pmm_discover',1,[6,7,7],3,14,6,1,1],
 ['native_disk_init_pmm_pages',1,[6,7,7],3,14,6,1,1]],
 'discover':[['native_disk_init_pmm_discover',2,[6,7,7],3,14,6,0,1]],
 'pages':[['native_disk_init_pmm_pages',2,[6,7,7],3,14,6,0,1]],
 'boot_memory':[['native_disk_boot_memory',2,[6,6,7],1,14,6,0,1],
 *[[name,1,[6,7,7],3,14,6,1,1] for name in ('boot_native_mmap','boot_native_e820','boot_native_reservation')]],
 'mmap':[['boot_native_mmap',2,[6,7,7],3,14,6,0,1]]}
ROLE_COMPILERS={**ordinary.ROLE_COMPILERS,'pool_pair':'disjoint','boot_memory':'disjoint',
 'discover':'views','pages':'views','mmap':'views'}
EXTRA_SOURCES=dict(pool_pair='src/default_task_pool_pair.hepta',discover='src/pmm_multi_init.hepta',
 pages='src/pmm_multi_arena.hepta',boot_memory='src/disk_boot_memory.hepta',mmap='src/multiboot_mmap.hepta')
KERNEL_SOURCES=dict(alias_retire='src/directory_workspace327_owner_v2_alias_retire.hepta',
 activation='src/directory_workspace327_activation.hepta',lease='src/directory_workspace327_lease.hepta')
KERNEL_EXPORTS=dict(alias_retire='directory327_alias_retire',activation='directory327_activate',lease='directory327_lease')
COPIED_FUNCTIONS=('inspect_object','text_bindings','admit_and_link_static','measure_stack')
COPIED_SOURCE='tests/directory_workspace327_claim_retirement_build_support.py'

def composition(roles):
    roles=tuple(roles);assert roles==LINK_ORDER
    exports=tuple(name for role in roles for name in ROLE_EXPORTS[role])
    assert len(roles)==13 and len(exports)==len(set(exports))==21
    assert sum(map(len,(ROLE_RECORDS[r] for r in roles)))==33
    assert sum(map(len,(ROLE_IMPORT_SITES[r] for r in roles)))==13
    return dict(roles=roles,exports=exports,objects=13,records=33,relocations=13,export_count=21,metadata_bytes=10976)

def adapted(raw,public):
    header,body=raw.split(b'\n',1)
    assert header==b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
    found=re.match(rb'fn ([A-Za-z_0-9]+)\(',body);assert found
    prior=found.group(1);public=public.encode()
    assert body.count(b'fn '+prior+b'(')==1
    assert not re.search(rb'"function"\s*:\s*"'+prior+rb'"',body)
    changed=body.replace(b'fn '+prior+b'(',b'fn '+public+b'(',1)
    assert changed.replace(b'fn '+public+b'(',b'fn '+prior+b'(',1)==body
    return b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports('+public+b')\n'+changed

def role_source(role):
    if role in ordinary.LINK_ORDER:return ordinary.role_source(role)
    raw=(ROOT/EXTRA_SOURCES[role]).read_bytes()
    return adapted(raw,ROLE_EXPORTS[role][0]) if role in ('discover','pages','mmap') else raw

def function_bytes(raw,name):
    text=raw.decode();nodes=[n for n in ast.parse(text).body if isinstance(n,ast.FunctionDef) and n.name==name]
    assert len(nodes)==1,name
    return ast.get_source_segment(text,nodes[0]).encode()

def source_binding():
    base=ordinary.source_binding();privileged=alias.source_binding();lease=lease_author.check()
    pool=json.loads((ROOT/'compatibility/default-task-pool-pair-abi.json').read_bytes())
    boot=json.loads((ROOT/'compatibility/disk-boot-memory-abi.json').read_bytes())
    assert pool['source_sha256']==sha(role_source('pool_pair'))
    assert pool['source_bytes']==len(role_source('pool_pair'))
    assert pool['profile']=='hepta.hia.program.disjoint.v1'
    assert boot['source_sha256']==sha(role_source('boot_memory'))
    assert boot['profile']=='hepta.hia.program.disjoint.v1'
    assert (boot['receipt_offset'],boot['receipt_version'])==(32,2)
    preserved={}
    original=(ROOT/COPIED_SOURCE).read_bytes();current=Path(__file__).read_bytes()
    for name in COPIED_FUNCTIONS:
        a=function_bytes(original,name);b=function_bytes(current,name);assert a==b,name
        preserved[name]=dict(bytes=len(a),sha256=sha(a),whole_function_byte_identical=True)
    for role in LINK_ORDER:
        expected=b'hia-asm.v1 hepta.hia.program.'+(b'link-views' if ROLE_COMPILERS[role]=='views' else b'disjoint')+b'.v1 selfhost_elf'
        assert role_source(role).split(b'\n',1)[0]==expected,role
    return dict(ordinary=base,alias=privileged,lease=lease,pool_contract=pool,boot_contract=boot,
        preserved_static_gate_functions=preserved,
        public_definition_adapters={r:dict(original=identity(ROOT/EXTRA_SOURCES[r]),adapted_sha256=sha(role_source(r)),
        complete_inverse_to_original=True) for r in ('discover','pages','mmap')},
        privileged_host_loads=0,guest_executions=0,physical_grants_not_inferred_from_metadata=True)

def source_paths():
    paths=set(ordinary.source_paths())|set(alias.source_paths())
    paths.update(ROOT/name for name in EXTRA_SOURCES.values())
    paths.update(ROOT/name for name in KERNEL_SOURCES.values())
    paths.update(ROOT/name for name in lease_author.PINS)
    paths.update([Path(__file__).resolve(),Path(lease_author.__file__).resolve(),lease_author.SOURCE,lease_author.ABI,
      ROOT/'tests/directory_workspace327_lease_reference.py',ROOT/'compatibility/default-task-pool-pair-abi.json',
      ROOT/'compatibility/disk-boot-memory-abi.json',ROOT/'tests/disk_init_pmm_build_support.py',
      ROOT/'tests/fixtures/disk_init_memory_builder_4b322c08.py.txt'])
    assert all(p.is_file() and p.is_relative_to(ROOT) for p in paths)
    return sorted(paths)

def qualifiers(compilers):
    core=Path(compilers['core']['path'])
    lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
    assert sha(core.read_bytes())==lock['compiler_sha256']
    for row in compilers.values():assert identity(row['path'])==row
    return dict(views=views.validate_compiler(Path(compilers['views']['path']).parent),
      disjoint=disjoint.validate_compiler(Path(compilers['disjoint']['path']).parent),
      kernel=alias.compiler_binding(Path(compilers['kernel']['path']).parent))

def inspect_kernel(row):
    raw=Path(row['path']).read_bytes();value=alias.inspect_object(raw);parsed=elf(raw)
    assert value['object_sha256']==row['object_sha256']
    assert not [s for s in parsed['sections'].values() if s['type'] in (4,9) and s['size']]
    assert parsed['sections']['.text']['flags']==6
    return value

def snapshot_sources(output):
    rows={}
    for p in source_paths():
        raw=p.read_bytes();dest=output/'inputs'/p.relative_to(ROOT);dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_bytes(raw);assert dest.read_bytes()==p.read_bytes()==raw
        rows[str(p.relative_to(ROOT))]=identity(p)
    return rows

def verify_sources(result):
    assert set(result['source_inputs'])=={str(p.relative_to(ROOT)) for p in source_paths()}
    output=Path(result['output'])
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert (output/'inputs'/name).read_bytes()==(ROOT/name).read_bytes()
    assert source_binding()==result['binding']

def command(result,output,label,argv,*,input_bytes=None,env=None,timeout=90,pass_fds=()):
    """Record process creation/return separately, including genuine failures."""
    row=dict(label=label,argv=list(map(str,argv)),cwd=str(output),environment=env,
      launch_attempted=True,started=False,returncode=None,timed_out=False)
    result['commands'].append(row);write_json(output/'report.json',result)
    start=time.monotonic();process=None
    try:
        process=subprocess.Popen(row['argv'],cwd=output,env=env,stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
          stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True,pass_fds=pass_fds)
        row['started']=True;write_json(output/'report.json',result)
        try:stdout,stderr=process.communicate(input_bytes,timeout=timeout)
        except subprocess.TimeoutExpired:
            row['timed_out']=True;process.kill();stdout,stderr=process.communicate()
        row['returncode']=process.returncode
        for stream,raw in (('stdout',stdout),('stderr',stderr)):
            p=output/(label+'.'+stream);p.write_bytes(raw);row[stream]=identity(p)
        assert not row['timed_out'] and row['returncode']==0,row
        return stdout
    except BaseException:
        if process is not None and process.poll() is None:
            process.kill();stdout,stderr=process.communicate();row['returncode']=process.returncode
            for stream,raw in (('stdout',stdout),('stderr',stderr)):
                p=output/(label+'.'+stream);p.write_bytes(raw);row[stream]=identity(p)
        raise
    finally:
        row['elapsed_seconds']=time.monotonic()-start;write_json(output/'report.json',result)

def compile_pair(result,output,role,source,compiler,*,privileged=False):
    directory=output/'objects';directory.mkdir(exist_ok=True)
    (directory/(role+'.hepta')).write_bytes(source)
    raws=[]
    for n in range(2):
        label=role+f'.compile-{n}'
        raw=command(result,output,label,[compiler],input_bytes=source,env={'PATH':''},timeout=90)
        raws.append(raw)
    assert raws[0]==raws[1]
    path=directory/(role+'.o');path.write_bytes(raws[0]);parsed=elf(raws[0]);section=parsed['sections']['.text']
    row=dict(path=str(path),object_sha256=sha(raws[0]),source_sha256=sha(source),compiler_sha256=sha(Path(compiler).read_bytes()),
      text_bytes=section['size'],text_sha256=sha(section['data']),empty_PATH_identical_compiles=2)
    if privileged:
        row['inspection']=inspect_kernel(row)
    else:
        row['abi']=abi_records(path);inspect_object(row,role)
    return row

def files(output):
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob('*')) if p.is_file() and p!=output/'report.json'}

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    output=Path(result['output']);verify_sources(result)
    assert result['qualifications']==qualifiers(result['compilers'])
    assert result['output_files']==files(output)
    assert len(result['commands'])==32
    rows=result['objects'];kernels=result['privileged_objects']
    assert set(rows)==set(LINK_ORDER) and set(kernels)==set(KERNEL_SOURCES)
    for role,row in [*rows.items(),*kernels.items()]:
        source=(ROOT/KERNEL_SOURCES[role]).read_bytes() if role in kernels else role_source(role)
        assert (output/'objects'/(role+'.hepta')).read_bytes()==source
        assert row['source_sha256']==sha(source)
        assert row['compiler_sha256']==result['compilers']['kernel' if role in kernels else ROLE_COMPILERS[role]]['sha256']
        for n in range(2):
            label=role+f'.compile-{n}';command_row=next(r for r in result['commands'] if r['label']==label)
            assert command_row['returncode']==0 and not command_row['timed_out'] and command_row['started']
            assert command_row['environment']=={'PATH':''}
            assert command_row['argv']==[result['compilers']['kernel' if role in kernels else ROLE_COMPILERS[role]]['path']]
            assert Path(command_row['stdout']['path']).read_bytes()==Path(row['path']).read_bytes()
            assert Path(command_row['stderr']['path']).read_bytes()==b''
        inspect_kernel(row) if role in kernels else inspect_object(row,role)
    assert result['static_text_binding']==text_bindings([rows[r] for r in LINK_ORDER],result['graph']['linked']['path'])
    assert result['stack']==measure_stack(result['graph']['linked']['path'])
    gate=result['graph']['prelink'];admission=output/'admission'
    assert (gate['objects'],gate['records'],gate['relocations'],gate['code'])==(13,33,13,0)
    assert (admission/'bundle.bin').read_bytes()==unified.bundle([Path(rows[r]['path']).read_bytes() for r in LINK_ORDER])
    answer=(admission/'gate-output.bin').read_bytes()
    assert answer[:8]==b'HIALVO01' and struct.unpack_from('<3Q',answer,8)==(13,33,13)
    order=list(struct.unpack_from('<13Q',answer,32));assert sorted(order)==list(range(13))
    assert answer[136:]==bytes(120)
    providers={name:index for index,r in enumerate(LINK_ORDER) for name in ROLE_EXPORTS[r]}
    assert all(order.index(providers[name])<order.index(i) for i,r in enumerate(LINK_ORDER) for name in ROLE_IMPORT_SITES[r])
    assert result['privileged_host_loads']==result['subject_host_calls']==result['guest_executions']==0
    return result

def build(args):
    output=Path(args.output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='RUNNING',output=str(output),commands=[],objects={},privileged_objects={},
      privileged_host_loads=0,subject_host_calls=0,guest_executions=0,default_runtime_adopted=False,full_linux_acceptance='HOLD')
    try:
        result['binding']=source_binding();result['source_inputs']=snapshot_sources(output)
        compilers=dict(core=Path(args.core_compiler).resolve(),views=Path(args.views_compiler_dir).resolve()/'compiler-rebuilt-2',
          disjoint=Path(args.disjoint_compiler_dir).resolve()/'compiler-rebuilt-2',kernel=Path(args.kernel_compiler_dir).resolve()/'compiler-rebuilt-2')
        result['compilers']={k:identity(p) for k,p in compilers.items()}
        result['qualifications']=qualifiers(result['compilers'])
        result['python']=identity(Path(sys.executable).resolve());result['python_version']=sys.version
        for role in LINK_ORDER:
            result['objects'][role]=compile_pair(result,output,role,role_source(role),compilers[ROLE_COMPILERS[role]])
        for role,name in KERNEL_SOURCES.items():
            result['privileged_objects'][role]=compile_pair(result,output,role,(ROOT/name).read_bytes(),compilers['kernel'],privileged=True)
        admission=output/'admission';admission.mkdir()
        rows=[result['objects'][r] for r in LINK_ORDER]
        result['graph']=admit_and_link_static(compilers['core'],admission,rows)
        result['static_text_binding']=text_bindings(rows,result['graph']['linked']['path'])
        result['stack']=measure_stack(result['graph']['linked']['path'],receipt_path=output/'standalone-stack.json')
        result['status']='COMPILED';result['output_files']=files(output);verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
    finally:
        result['actual_hia_compiler_processes']=sum(r['started'] for r in result['commands'])+(1 if (output/'admission/gate.stdout').is_file() else 0)
        result['actual_native_gate_calls']=1 if (output/'admission/gate-output.bin').is_file() else 0
        result['output_files']=files(output);write_json(output/'report.json',result)
    return result


def inspect_object(row,role):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items() if value['info']==18 and value['section']==section['index']}
    assert role in LINK_ORDER
    wanted_exports=ROLE_EXPORTS[role]
    sites_wanted=ROLE_IMPORT_SITES[role];wanted_imports=set(sites_wanted)
    assert set(exports)==set(wanted_exports)
    for symbol in exports.values():assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
    undefined={name:r for name,r in parsed['symbols'].items() if name and r['section']==0}
    assert set(undefined)==wanted_imports and all(r['info']==18 for r in undefined.values())
    records=abi_records(Path(row['path']));assert records==row['abi']
    expected=ROLE_RECORDS[role]
    assert [[r['name'],r['kind'],r['parameters'],r['result'],r['effects'],r['register_words'],r['calls'],r['contract']] for r in records]==expected
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,32+320*len(expected))
    assert metadata['data'][:8]==b'HIALVW01'
    relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
    assert relocation['size']==24*len(sites_wanted)
    assert all(not r['size'] or name=='.rela.text' for name,r in parsed['sections'].items() if r['type'] in (4,9))
    names=[];sites=[]
    for at in range(0,relocation['size'],24):
        offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
        assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=section['size']
        assert section['data'][offset-1]==0xe8 and section['data'][offset:offset+4]==bytes(4)
        symbol=parsed['records'][info>>32];assert symbol['section']==0 and symbol['name'] in wanted_imports
        names.append(symbol['name']);sites.append(offset)
    assert sorted(names)==sorted(sites_wanted) and len(set(sites))==len(sites_wanted)
    assert row['source_sha256']==sha(role_source(role))
    return raw,parsed,exports,records

def text_bindings(rows,library,*,roles=LINK_ORDER):
    spec=composition(roles);roles=spec['roles'];assert len(rows)==spec['objects']
    inspected=[inspect_object(row,role) for role,row in zip(roles,rows,strict=True)]
    linked_raw=Path(library).read_bytes();assert linked_raw[:6]==b'\x7fELF\x02\x01'
    assert struct.unpack_from('<HHI',linked_raw,16)==(3,62,1)
    final=elf(linked_raw);results={};intervals=[];metadata=[]
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    assert not {name for name,row in final['symbols'].items() if name and row['section']==0}
    assert {name for name,row in final['symbols'].items() if row['info']==18 and row['section']==final['sections']['.text']['index']}==set(spec['exports'])
    for role,row,(raw,parsed,exports,records) in zip(roles,rows,inspected,strict=True):
        wanted=ROLE_IMPORT_SITES[role];count=len(wanted)
        section=parsed['sections']['.text'];bases={final['symbols'][name]['value']-s['value'] for name,s in exports.items()}
        assert len(bases)==1;base=bases.pop();expected=bytearray(section['data']);calls=[];names=[]
        relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''));assert relocation['size']==24*count
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            assert info&0xffffffff==4 and addend==-4 and expected[offset-1]==0xe8 and expected[offset:offset+4]==bytes(4)
            target=parsed['records'][info>>32]['name'];assert target in wanted
            destination=final['symbols'][target]['value'];displacement=destination+addend-base-offset
            assert -(1<<31)<=displacement<(1<<31);struct.pack_into('<i',expected,offset,displacement)
            calls.append(dict(offset=offset,target=target,address=destination,displacement=displacement));names.append(target)
        assert sorted(names)==sorted(wanted)
        final_text=final['sections']['.text'];at=base-final_text['address']
        assert 0<=at and at+len(expected)<=final_text['size']
        assert final_text['data'][at:at+len(expected)]==expected
        for name,symbol in exports.items():
            linked=final['symbols'][name];assert linked['info']==18 and linked['size']==symbol['size']
        intervals.append((base,base+len(expected)))
        raw_meta=parsed['sections']['.hia.abi'];assert raw_meta['size']%8==0;metadata.append(raw_meta['data'])
        results[role]=dict(object_sha256=sha(raw),text_base=base,text_bytes=len(expected),
            original_text_sha256=sha(section['data']),linked_text_sha256=sha(expected),relocations=calls,
            exports={name:dict(address=final['symbols'][name]['value'],object_offset=s['value'],bytes=s['size']) for name,s in exports.items()},abi_records=records)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    section=final['sections']['.hia.abi'];assert (section['type'],section['flags'],section['alignment'],section['size'])==(1,0,8,spec['metadata_bytes'])
    assert section['data']==b''.join(metadata)
    for role in set(roles)&{'e820','reservation'}:
        assert results[role]['original_text_sha256']==results[role]['linked_text_sha256']
    assert sum(len(row['relocations']) for row in results.values())==spec['relocations']
    return dict(objects=results,nonoverlapping_whole_texts=True,complete_original_provider_objects_preserved=True,
        all_declared_exports_preserved=True,complete_export_count=spec['export_count'],only_declared_rel32_changed=True,
        metadata=dict(bytes=spec['metadata_bytes'],sha256=sha(section['data']),alignment=8,explicit_link_order=list(roles),
            record_counts=[len(ROLE_RECORDS[role]) for role in roles],complete_original_sections_concatenated=True,extra_padding_bytes=0),
        linked_file_bytes_only=True,subject_library_loaded=False,
        ordinary_contract=1,mixed_privileged_prelink_claim=False)

def admit_and_link_static(core_compiler,output,rows,*,roles=LINK_ORDER):
    """Run the unchanged cap24 gate, then link subject bytes without loading them.

    The published gate retains its existing native loader and execution. Only
    the explicitly enumerated one- or three-object subjects use this static-only link; no CDLL is constructed
    for their library and no subject export is exposed to a host caller.
    """
    spec=composition(roles);roles=spec['roles']
    output=Path(output).resolve();paths=[Path(row['path']) for row in rows]
    hashes=[row['object_sha256'] for row in rows];assert len(paths)==spec['objects']
    tools={}
    for name in ('ld','nm'):
        executable=shutil.which(name);assert executable,name
        tools[name]=identity(Path(executable).resolve())
    attempt=dict(schema=LINK_SCHEMA,status='FAIL',
        tools=tools,commands=[],subject_library_loaded=False,subject_entry_calls=0)
    def command(label,arguments,*,pass_fds=()):
        stdout=output/(label+'.stdout');stderr=output/(label+'.stderr')
        with stdout.open('xb') as out,stderr.open('xb') as err:
            result=subprocess.run(arguments,stdout=out,stderr=err,timeout=60,pass_fds=pass_fds)
        row=dict(label=label,arguments=arguments,returncode=result.returncode,
            stdout=identity(stdout),stderr=identity(stderr))
        attempt['commands'].append(row)
        write_json(output/'static-link-report.json',attempt)
        assert result.returncode==0,row
        return stdout.read_bytes()
    try:
        with unified.sealed_objects(paths,hashes) as snapshot:
            gate_library,gate,receipt=unified.load_unified_gate(output,core_compiler)
            assert (receipt['object_capacity'],receipt['output_bytes'])==(24,256)
            payload=unified.bundle(snapshot['payloads']);(output/'bundle.bin').write_bytes(payload)
            code,answer,workspace=unified.gate_call(gate,payload)
            (output/'gate-output.bin').write_bytes(answer);(output/'gate-workspace.bin').write_bytes(workspace)
            assert code==0 and answer[:8]==b'HIALVO01',(code,answer.hex())
            records=[record for path in snapshot['paths'] for record in abi_records(path)]
            relocations=sum(elf(raw)['sections'].get('.rela.text',dict(size=0))['size']//24 for raw in snapshot['payloads'])
            assert struct.unpack_from('<3Q',answer,8)==(len(rows),len(records),relocations)==(spec['objects'],spec['records'],spec['relocations'])
            order=list(struct.unpack_from('<'+str(len(rows))+'Q',answer,32));assert sorted(order)==list(range(len(rows)))
            assert len(answer)==256 and answer[32+8*len(rows):]==bytes(224-8*len(rows))
            assert all(row['contract']==1 and row['register_words']<=6 for row in records)
            unified.verify_originals(paths,snapshot['payloads'])
            linked_dir=output/'linked';linked_dir.mkdir()
            shared=linked_dir/(spec['exports'][0]+'.so')
            command('subject-link',[tools['ld']['path'],'-shared','--no-undefined','-Bsymbolic',
                '-z','noexecstack','-o',str(shared),*map(str,snapshot['paths'])],
                pass_fds=snapshot['descriptors'])
            assert command('subject-undefined-symbols',[tools['nm']['path'],'-u',str(shared)]).strip()==b''
            raw=shared.read_bytes();assert raw[:6]==b'\x7fELF\x02\x01'
            assert struct.unpack_from('<HHI',raw,16)==(3,62,1)
            final=elf(raw);assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
            binding=text_bindings(rows,shared,roles=roles)
            unified.verify_originals(paths,snapshot['payloads'])
            for row in tools.values():assert identity(row['path'])==row
            linked=dict(path=str(shared),shared_sha256=sha(raw),
                admitted_objects_match_linked_objects=True,complete_linked_text_unchanged=True,
                subject_library_loaded=False,subject_entry_calls=0,undefined_symbols=[],
                bindings=[binding['objects'][name] for name in roles])
            prelink=dict(code=code,objects=spec['objects'],records=spec['records'],relocations=spec['relocations'],order=order,native_gate=receipt,
                profile=receipt['profile'],object_capacity=24,output_bytes=256,selected_by_object_count=True,
                input_sha256=sha(payload),output_sha256=sha(answer),workspace_sha256=sha(workspace),
                complete_readonly_input_unchanged=True,immutable_link_inputs=True,
                admitted_object_sha256=snapshot['sha256'],linux_memfd_seals=snapshot['seals'])
        attempt.update(status='STATIC_LINKED',prelink=prelink,linked=linked)
        return dict(prelink=prelink,linked=linked)
    except BaseException as error:
        attempt['error']=repr(error);raise
    finally:write_json(output/'static-link-report.json',attempt)

def measure_stack(library,*,roles=LINK_ORDER,receipt_path=None):
    """Attempt every declared complete export before rejecting any export bound."""
    spec=composition(roles);library=Path(library).resolve();before=identity(library)
    result=dict(schema='heptakernel.default-task-workspace-memory-stack.v1',status='FAIL',library=before,exports={},
        fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,external_call_return_bytes=8,
        standalone_only=True,full_image_four_stack_proofs_required=True,
        physical_bootstrap_stack_not_proved_here=True,resident_fit_proved=False,subject_entry_calls=0,
        declared_export_count=spec['export_count'],export_analysis_attempts=0,complete_export_count=0,
        all_declared_export_analyses_attempted=False,all_declared_complete_export_graphs_analyzed=False)
    try:
        parsed=elf(library.read_bytes());section=parsed['sections']['.text']
        symbols={name:r['value'] for name,r in parsed['symbols'].items()}
        decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
        decoder_id=identity(decoder);policy=stack.load_policy()
        assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
        result.update(checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id)
        instructions=stack.decode(section['data'],section['address'],decoder)
        for name in spec['exports']:
            row=dict(status='FAIL',complete_graph_analyzed=False,policy_passed=False)
            result['exports'][name]=row;result['export_analysis_attempts']+=1;analyzer=None
            try:
                analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
                bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
                complete=bound['bytes']+8;required=3*complete+4096
                row.update(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,
                    required_stack_bytes=required,reachable_functions=len(analyzer.functions),
                    critical_chain=bound['chain'],complete_graph_analyzed=True,policy_passed=required<=65536,
                    status='PASS' if required<=65536 else 'FAIL')
                result['complete_export_count']+=1
            except Exception as error:
                row.update(analysis_error=repr(error),analysis_error_type=type(error).__name__)
                if analyzer is not None:
                    row['partial_function_addresses']=sorted(analyzer.functions)
                    row['partial_function_count']=len(analyzer.functions)
            finally:
                if receipt_path is not None:write_json(receipt_path,result)
        analyzed={name:row for name,row in result['exports'].items() if row['complete_graph_analyzed']}
        analysis_failures={name:row for name,row in result['exports'].items() if not row['complete_graph_analyzed']}
        policy_failures={name:row for name,row in analyzed.items() if not row['policy_passed']}
        worst=max(analyzed,key=lambda name:analyzed[name]['required_stack_bytes']) if analyzed else None
        result.update(maximum_export=worst,required_stack_bytes=analyzed[worst]['required_stack_bytes'] if worst else None,
            all_declared_export_analyses_attempted=result['export_analysis_attempts']==spec['export_count'],
            all_declared_complete_export_graphs_analyzed=len(analyzed)==spec['export_count'],
            analysis_failures=analysis_failures,policy_failures=policy_failures,
            aggregate_rejection_after_all_export_attempts=True)
        assert identity(library)==before and identity(decoder)==decoder_id
        assert result['all_declared_export_analyses_attempted']
        assert not analysis_failures and not policy_failures,dict(fixed_stack_bytes=65536,
            minimum_capacity_multiple=3,additional_reserve_bytes=4096,external_call_return_bytes=8,
            analysis_failures=analysis_failures,failing_complete_export_bounds=policy_failures)
        assert result['all_declared_complete_export_graphs_analyzed']
        result['status']='PASS';return result
    except BaseException as error:
        result['error']=repr(error);raise
    finally:
        if receipt_path is not None:write_json(receipt_path,result)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','views-compiler-dir','disjoint-compiler-dir','kernel-compiler-dir','output','verify-report'):p.add_argument('--'+name)
    a=p.parse_args()
    if a.verify_report:
        assert all(getattr(a,k) is None for k in ('core_compiler','views_compiler_dir','disjoint_compiler_dir','kernel_compiler_dir','output'))
        r=verify(json.loads(Path(a.verify_report).read_bytes()))
    else:
        assert all(getattr(a,k) for k in ('core_compiler','views_compiler_dir','disjoint_compiler_dir','kernel_compiler_dir','output'))
        r=build(a)
    print(json.dumps(dict(schema=SCHEMA,status=r['status'],objects=len(r['objects']),privileged_objects=len(r['privileged_objects']),
      source_inputs=len(r['source_inputs']),actual_hia_compiler_processes=r['actual_hia_compiler_processes'],
      native_gate_calls=r['actual_native_gate_calls'],new_guest_executions=0,new_privileged_calls=0),sort_keys=True))

if __name__=='__main__':main()
