#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind FIONBIO and the three retained usercopy objects without executing them.

The preserved planner/ownership pair has an ordinary native gate24 result.
This helper separately authenticates a four-object mixed-profile closure and
sealed link. It does not claim a new mixed-profile native HIA admission gate.
"""
from __future__ import annotations
import ast
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import time
import disk_init_fionbio_progress as progress_log

if sys.flags.optimize or not __debug__:
    raise SystemExit('FIONBIO usercopy closure requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
SCHEMA='heptakernel.disk-init-fionbio-usercopy-closure.v1'
ORIGINAL_SCHEMA='heptakernel.disk-init-nonblock-runtime-native-build.v1'
COMPONENT_SCHEMA='heptakernel.disk-init-fionbio-native-build.v1'
ROLES=('fionbio','planner','ownership','transfer')
EXPORTS={
    'native_disk_init_fionbio_frame':([7,7,7],3,30,0),
    'native_disk_init_fionbio_preflight':([6,7],1,10,0),
    'native_disk_init_fionbio_commit':([6,7,1,3],1,14,0),
}
IMPORTS={
    'native_disk_init_usercopy_plan':([6,6,7],1,14,1),
    'native_disk_init_usercopy':([6,6,7],1,30,1),
}
WORKERS={
    'original105':('disk_init_nonblock_runtime_build_support','verify_build',ORIGINAL_SCHEMA,105),
    'component':('disk_init_fionbio_build_support','verify',COMPONENT_SCHEMA,1),
}
sha=lambda raw:hashlib.sha256(raw).hexdigest()


def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))


def write_json(path,value):
    path=Path(path);temporary=path.with_suffix(path.suffix+'.new')
    temporary.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n');temporary.replace(path)


def _modules():
    import hia_link_scalar_support as objects
    import hia_link_views_support as views
    import userviews_contract as user
    import hia_object_snapshot as snapshots
    return objects,views,user,snapshots


def source_paths():
    """Static local parser/gate dependency closure; never inspect sys.modules."""
    modules=_modules()
    seeds={Path(__file__).resolve(),*(Path(module.__file__).resolve() for module in modules),
        ROOT/'tools/hia_view_prelink24.py',ROOT/'tools/author_hia_view_prelink24.py',
        ROOT/'tests/disk_init_nonblock_runtime_build_support.py',
        ROOT/'tests/disk_init_fionbio_build_support.py'}
    seen,pending=set(),list(seeds)
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file(),path
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[item.name for item in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+item.name for item in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tools'/suffix,ROOT/'tests'/suffix):
                    if candidate.is_file():pending.append(candidate)
    seen.update(ROOT/name for name in ('src/hia_view_prelink24.hepta',
        'compatibility/hia-view-prelink24-lock.json','compatibility/hia-toolchain-lock.json'))
    return sorted(seen)


VERIFY_SCRIPT=r'''
import hashlib,importlib,json,sys
from pathlib import Path
assert not sys.flags.optimize and __debug__
label,module_name,function_name,report_name,module_name_path,module_sha=sys.argv[1:]
path=Path(report_name).resolve();raw=path.read_bytes();report=json.loads(raw)
module_path=Path(module_name_path).resolve();root=module_path.parents[1]
assert module_path.parent==root/'tests'
assert hashlib.sha256(module_path.read_bytes()).hexdigest()==module_sha
sys.path[:0]=[str(root/'tools'),str(root/'tests')]
module=importlib.import_module(module_name)
assert Path(module.__file__).resolve()==module_path
getattr(module,function_name)(report)
assert path.read_bytes()==raw
count=report['linked_object_count'] if label=='original105' else 1
print(json.dumps(dict(label=label,status='VERIFIED',schema=report['schema'],
 report=dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()),
 module=dict(path=str(module_path),bytes=module_path.stat().st_size,sha256=module_sha),
 source_input_count=len(report['source_inputs']),native_object_count=count,
 privileged_entries=0),sort_keys=True))
'''


def _context(value,label):
    module_name,function,schema,count=WORKERS[label]
    assert value['schema']==schema and value['status']=='COMPILED'
    path=Path(value['output'])/'report.json';receipt=identity(path)
    assert json.loads(path.read_bytes())==value
    matches=[Path(name) for name in value['source_inputs']
             if Path(name).name==module_name+'.py' and Path(name).parent.name=='tests']
    assert len(matches)==1
    module_path=matches[0].resolve();source_root=module_path.parents[1]
    for name,row in value['source_inputs'].items():
        original=Path(name).resolve()
        assert original.is_relative_to(source_root)
        assert identity(original)==row
        local=ROOT/original.relative_to(source_root)
        assert local.is_file() and sha(local.read_bytes())==row['sha256'],str(local)
    module=identity(module_path)
    assert module==value['source_inputs'][str(module_path)]
    argv=[sys.executable,'-I','-S','-B','-c',VERIFY_SCRIPT,label,module_name,function,
          str(path.resolve()),str(module_path),module['sha256']]
    return dict(report=receipt,module=module,source_root=str(source_root),
                schema=schema,native_object_count=count,argv=argv)


def _verify_input(value,label,directory=None):
    context=_context(value,label);started=time.monotonic()
    with progress_log.phase('closure.worker.'+label) as worker_progress:
        result=subprocess.run(context['argv'],capture_output=True,timeout=600)
        worker_progress.exit_code=result.returncode
    observed=None
    try:observed=json.loads(result.stdout)
    except (UnicodeError,ValueError):pass
    record=dict(argv=context['argv'],returncode=result.returncode,
        duration_seconds=time.monotonic()-started,python=identity(sys.executable),
        verifier_source_sha256=sha(VERIFY_SCRIPT.encode()))
    if directory is not None:
        directory=Path(directory);directory.mkdir(parents=True,exist_ok=False)
        for stream in ('stdout','stderr'):
            path=directory/stream;path.write_bytes(getattr(result,stream));record[stream]=identity(path)
        write_json(directory/'command.json',record)
    assert result.returncode==0 and observed is not None,(label,record,result.stderr.decode(errors='replace'))
    expected=dict(label=label,status='VERIFIED',schema=context['schema'],
        report=context['report'],module=context['module'],source_input_count=len(value['source_inputs']),
        native_object_count=context['native_object_count'],privileged_entries=0)
    assert observed==expected
    assert identity(context['report']['path'])==context['report']
    return dict(context={key:entry for key,entry in context.items() if key!='argv'},
                result=observed,command=record)


def _child(value,field):
    report=value[field];receipt=value[field+'_report']
    assert identity(receipt['path'])==receipt
    assert json.loads(Path(receipt['path']).read_bytes())==report
    assert report['status']=='COMPILED'
    return report


def _select(original105,component):
    assert original105['schema']==ORIGINAL_SCHEMA and original105['status']=='COMPILED'
    assert component['schema']==COMPONENT_SCHEMA and component['status']=='COMPILED'
    paths,hashes=original105['object_paths'],original105['object_sha256']
    assert len(paths)==len(hashes)==len(set(paths))==original105['linked_object_count']==105
    providers=_child(original105,'usercopy_providers')
    transfer=_child(original105,'usercopy_transfer')
    planner=providers['planner']
    assert identity(providers['planner_report']['path'])==providers['planner_report']
    assert json.loads(Path(providers['planner_report']['path']).read_bytes())==planner
    selected=original105['selected_usercopy_ordinary_providers']
    assert len(selected)==len(providers['object_paths'])==len(providers['object_sha256'])==21
    result=[]
    row=component['native']
    assert row['path'] not in paths and row['object_sha256'] not in hashes
    assert component['compiler']==original105['compiler_identities']['user_views']
    assert component['compiler_qualification']==original105['toolchains']['user_views']
    assert component['binding']['contract']['frame']['exact_root_bytes']==[160,8192,122880]
    result.append(dict(role='fionbio',path=row['path'],object_sha256=row['object_sha256'],
        original_runtime_index=None,candidate_runtime_index=105,source=row['original_source']))
    for role in ('planner','ownership'):
        supplied=planner['objects']['plan' if role=='planner' else 'ownership']
        i=providers['object_paths'].index(supplied['path'])
        resident=selected[i];position=paths.index(resident)
        raw=Path(resident).read_bytes()
        assert raw==Path(supplied['path']).read_bytes()
        assert sha(raw)==supplied['object_sha256']==providers['object_sha256'][i]==hashes[position]
        result.append(dict(role=role,path=resident,object_sha256=hashes[position],
            original_runtime_index=position,candidate_runtime_index=position,
            original_provider_path=supplied['path'],complete_provider_bytes_identical=True))
    terminal=transfer['standalone']['usercopy_transfer']
    assert transfer['object_paths']==[terminal['path']] and transfer['object_sha256']==[terminal['object_sha256']]
    position=paths.index(terminal['path'])
    assert hashes[position]==terminal['object_sha256']
    assert original105['standalone']['usercopy_transfer']==terminal
    assert terminal['adaptation']=='public ELF symbol name only' and terminal['source_body_unchanged']
    abi=transfer['binding']['contract']
    assert abi['profile']=='hepta.hia.program.kernel-tlb.v1'
    assert abi['argument']=='plan:u64,plan_bytes:u64,owners:u64,owners_bytes:u64,stage:u64,stage_bytes:u64'
    assert abi['view_parameters']==['readbuf','readbuf','mutbuf']
    assert abi['root_bytes']==[192,65600,4096] and abi['result']=='u64' and abi['effect_mask']==30
    assert abi['public_symbol_rename_only']
    result.append(dict(role='transfer',path=terminal['path'],object_sha256=terminal['object_sha256'],
        original_runtime_index=position,candidate_runtime_index=position,source=terminal['original_source'],
        profile=abi['profile'],scalar_machine_words=6,source_abi=transfer['binding']['abi']))
    assert tuple(row['role'] for row in result)==ROLES
    assert len({row['path'] for row in result})==len({row['object_sha256'] for row in result})==4
    for row in result:assert sha(Path(row['path']).read_bytes())==row['object_sha256']
    return result,planner,transfer


def _relocations(parsed):
    section=parsed['sections'].get('.rela.text')
    if section is None:return []
    assert section['type']==4 and section['stride']==24 and section['size']%24==0
    text=parsed['sections']['.text']['data'];rows=[]
    for at in range(0,section['size'],24):
        offset,info,addend=struct.unpack_from('<QQq',section['data'],at)
        assert info&0xffffffff==4 and addend==-4 and 1<=offset<=len(text)-4
        assert text[offset-1]==0xe8 and text[offset:offset+4]==bytes(4)
        symbol=parsed['records'][info>>32]
        assert symbol['section']==0
        rows.append(dict(offset=offset,target=symbol['name'],addend=addend))
    assert len({row['offset'] for row in rows})==len(rows)
    return rows


def _closure(rows,component,planner,transfer):
    objects,views,user,_=_modules()
    payloads=[Path(row['path']).read_bytes() for row in rows]
    parsed=[objects.elf(raw) for raw in payloads]
    for raw in payloads:assert struct.unpack_from('<HHI',raw,16)==(1,62,1)
    caller=user.inspect_object(payloads[0],imports=IMPORTS,exports=EXPORTS)
    assert caller==component['native']['contract']
    ordinary=[views.abi_records(Path(rows[i]['path'])) for i in (1,2)]
    assert len(ordinary[0])==2 and len(ordinary[1])==1
    expected={
        ('native_disk_init_usercopy_plan',2):([6,6,7],1,14,0),
        ('native_disk_init_anon_ownership',1):([6,6,6],1,10,1),
        ('native_disk_init_anon_ownership',2):([6,6,6],1,10,0),
    }
    for record in ordinary[0]+ordinary[1]:
        key=(record['name'],record['kind'])
        assert key in expected and record['contract']==1 and record['register_words']==6
        assert (record['parameters'],record['result'],record['effects'],record['calls'])==expected[key]
    assert {(row['name'],row['kind']) for row in ordinary[0]+ordinary[1]}==set(expected)
    bound=user.bind_ordinary_providers(caller,ordinary[0]+ordinary[1])
    assert len(bound)==1 and bound[0]['name']=='native_disk_init_usercopy_plan'
    exports={}
    required=(
        set(EXPORTS),{'native_disk_init_usercopy_plan'},
        {'native_disk_init_anon_ownership'},{'native_disk_init_usercopy'})
    relocations=[]
    for i,item in enumerate(parsed):
        section=item['sections']['.text']
        names={name for name,record in item['symbols'].items()
               if record['info']==18 and record['section']==section['index']}
        assert names==required[i] and not names&exports.keys()
        for name in names:exports[name]=i
        relocations.append(_relocations(item))
    assert [len(group) for group in relocations]==[2,1,0,0]
    assert {row['target'] for row in relocations[0]}==set(IMPORTS)
    assert relocations[1][0]['target']=='native_disk_init_anon_ownership'
    assert not any(name.startswith('.hia.') for name in parsed[3]['sections'])
    edges=[]
    for i,group in enumerate(relocations):
        undefined={name for name,row in parsed[i]['symbols'].items() if name and row['section']==0}
        assert undefined=={row['target'] for row in group}
        for row in group:
            assert row['target'] in exports
            target=exports[row['target']]
            edges.append(dict(caller=ROLES[i],provider=ROLES[target],**row))
    assert {(row['caller'],row['provider'],row['target']) for row in edges}=={
        ('fionbio','planner','native_disk_init_usercopy_plan'),
        ('fionbio','transfer','native_disk_init_usercopy'),
        ('planner','ownership','native_disk_init_anon_ownership')}
    gate=planner['graph']['prelink']
    assert tuple(gate[key] for key in ('objects','records','relocations','object_capacity','code'))==(2,3,1,24,0)
    ordinary_paths=[rows[2]['path'],rows[1]['path']]
    ordinary_hashes=[rows[2]['object_sha256'],rows[1]['object_sha256']]
    assert gate['admitted_object_sha256']==ordinary_hashes
    assert gate['immutable_link_inputs'] and gate['complete_readonly_input_unchanged']
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),
                       ('gate-workspace.bin','workspace_sha256')):
        receipt=planner['gate_files'][name]
        assert identity(receipt['path'])==receipt and receipt['sha256']==gate[field]
    assert Path(planner['gate_files']['bundle.bin']['path']).read_bytes()==views.bundle(
        [Path(path).read_bytes() for path in ordinary_paths])
    answer=Path(planner['gate_files']['gate-output.bin']['path']).read_bytes()
    assert len(answer)==256 and answer[:8]==b'HIALVO01' and struct.unpack_from('<3Q',answer,8)==(2,3,1)
    assert sorted(struct.unpack_from('<2Q',answer,32))==[0,1] and answer[48:]==bytes(208)
    return dict(object_count=4,typed_metadata_record_count=8,external_relocation_count=3,
        native_symbol_export_count=6,symbol_exports=sorted(exports),edges=edges,
        caller_contract=caller,ordinary_contracts=ordinary,
        ordinary_import_binding=bound,
        terminal_binding=dict(name='native_disk_init_usercopy',caller_contract=4,
            provider_profile=transfer['binding']['contract']['profile'],parameters=[6,6,7],
            result=1,effects=30,machine_words=6,root_bytes=[192,65600,4096],
            terminal_object=identity(rows[3]['path']),no_synthetic_ordinary_abi=True,
            original_source_and_symbol_only_adaptation_verified=True),
        ordinary_native_gate=dict(prelink=gate,files=planner['gate_files'],
            selected_runtime_objects_byte_identical_to_admitted_pair=True),
        new_mixed_native_gate_executed=False)


def _linked(rows,path):
    objects,_,_,_=_modules()
    linked=Path(path).read_bytes()
    assert struct.unpack_from('<HHI',linked,16)==(3,62,1)
    final=objects.elf(linked);text=final['sections']['.text']
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    assert not {name for name,row in final['symbols'].items() if name and row['section']==0}
    result=[];metadata={};intervals=[]
    for row in rows:
        raw=Path(row['path']).read_bytes();original=objects.elf(raw)
        old_text=original['sections']['.text']
        exports={name:item for name,item in original['symbols'].items()
                 if item['info']==18 and item['section']==old_text['index']}
        bases={final['symbols'][name]['value']-item['value'] for name,item in exports.items()}
        assert len(bases)==1
        base=bases.pop();expected=bytearray(old_text['data'])
        changes=[]
        for relocation in _relocations(original):
            target=final['symbols'][relocation['target']]['value']
            displacement=target+relocation['addend']-(base+relocation['offset'])
            assert -(1<<31)<=displacement<(1<<31)
            struct.pack_into('<i',expected,relocation['offset'],displacement)
            changes.append(dict(relocation,displacement=displacement,target_address=target))
        start=base-text['address']
        assert start>=0 and text['data'][start:start+len(expected)]==expected
        intervals.append([base,base+len(expected),old_text['alignment'],row['role']])
        result.append(dict(role=row['role'],object=identity(row['path']),text_base=base,
            text_bytes=len(expected),original_text_sha256=sha(old_text['data']),
            linked_text_sha256=sha(bytes(expected)),exports=sorted(exports),
            relocations=changes,only_declared_rel32_changed=True))
        for name,section in original['sections'].items():
            if name.startswith('.hia.'):metadata[name]=metadata.get(name,b'')+section['data']
    assert set(metadata)=={'.hia.abi','.hia.uabi'}
    assert {name for name in final['sections'] if name.startswith('.hia.')}==set(metadata)
    for name,data in metadata.items():assert final['sections'][name]['data']==data
    intervals.sort();assert len(intervals)==4
    assert all(left[1]<=right[0] for left,right in zip(intervals,intervals[1:]))
    assert {name for name,row in final['symbols'].items() if row['info']==18 and row['section']!=0}=={
        name for row in result for name in row['exports']}
    return dict(objects=result,all_four_native_texts_bound=True,nonoverlapping_text_intervals=intervals,
        metadata={name:dict(bytes=len(data),sha256=sha(data)) for name,data in metadata.items()},
        complete_metadata_preserved=True,undefined_symbols=[],dynamic_relocations=False,
        privileged_image_loaded=False,privileged_entries=0)


def build(output,original105,component):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        guest_executions=0,privileged_entries=0,new_mixed_native_gate_executed=False,
        full_linux_acceptance='HOLD')
    try:
        report['input_verifications']={
            label:_verify_input(value,label,output/('verify-'+label))
            for label,value in (('original105',original105),('component',component))}
        rows,planner,transfer=_select(original105,component)
        closure=_closure(rows,component,planner,transfer)
        report.update(objects=rows,closure=closure,object_paths=[row['path'] for row in rows],
            object_sha256=[row['object_sha256'] for row in rows],
            source_inputs={str(path):identity(path) for path in source_paths()})
        for name,row in report['source_inputs'].items():
            target=output/'inputs'/Path(name).relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True)
            raw=Path(name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        _,_,_,snapshots=_modules()
        linker=original105['tools']['ld'];assert identity(linker['path'])==linker
        linked=output/'fionbio-usercopy-closure.so'
        with snapshots.sealed_objects(report['object_paths'],report['object_sha256']) as sealed:
            argv=[linker['path'],'-shared','-Bsymbolic','-z','defs','-z','noexecstack',
                  '-o',str(linked),*map(str,sealed['paths'])]
            started=time.monotonic()
            process=subprocess.run(argv,capture_output=True,pass_fds=sealed['descriptors'],timeout=90)
            command=dict(argv=argv,returncode=process.returncode,duration_seconds=time.monotonic()-started,
                linker=linker)
            for stream in ('stdout','stderr'):
                path=output/('link.'+stream);path.write_bytes(getattr(process,stream));command[stream]=identity(path)
            write_json(output/'link-command.json',command);report['link']=command
            assert process.returncode==0,command
            snapshots.verify_originals(report['object_paths'],sealed['payloads'])
            report['sealed_inputs']=dict(objects=4,object_sha256=sealed['sha256'],seals=sealed['seals'],
                actual_linker_inputs_are_sealed_memfds=True,original_files_unchanged=True)
        report.update(status='BOUND',linked=identity(linked),linked_binding=_linked(rows,linked))
        assert identity(linker['path'])==linker
        verify(report,original105,component)
        report['every_input_and_linked_byte_reread']=True
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    saved=json.loads((output/'report.json').read_bytes())
    assert saved==report,'FIONBIO closure differs after JSON persistence'
    return saved


def verify(report,original105,component):
    assert report['schema']==SCHEMA and report['status']=='BOUND'
    for label,value in (('original105',original105),('component',component)):
        fresh=_verify_input(value,label)
        saved=report['input_verifications'][label]
        assert fresh['context']==saved['context'] and fresh['result']==saved['result']
        assert saved['command']['returncode']==0
        assert saved['command']['argv']==fresh['command']['argv']
        assert saved['command']['python']==identity(sys.executable)
        assert saved['command']['verifier_source_sha256']==sha(VERIFY_SCRIPT.encode())
        for stream in ('stdout','stderr'):
            assert identity(saved['command'][stream]['path'])==saved['command'][stream]
        assert json.loads(Path(saved['command']['stdout']['path']).read_bytes())==saved['result']
    rows,planner,transfer=_select(original105,component)
    assert report['objects']==rows and report['closure']==_closure(rows,component,planner,transfer)
    assert report['object_paths']==[row['path'] for row in rows]
    assert report['object_sha256']==[row['object_sha256'] for row in rows]
    assert set(report['source_inputs'])==set(map(str,source_paths()))
    for name,row in report['source_inputs'].items():
        assert identity(name)==row
        copied=Path(report['output'])/'inputs'/Path(name).relative_to(ROOT)
        assert sha(copied.read_bytes())==row['sha256']
    assert identity(report['linked']['path'])==report['linked']
    assert report['linked_binding']==_linked(rows,report['linked']['path'])
    assert report['link']['returncode']==0
    assert report['link']['linker']==original105['tools']['ld']
    assert identity(report['link']['linker']['path'])==report['link']['linker']
    for stream in ('stdout','stderr'):assert identity(report['link'][stream]['path'])==report['link'][stream]
    saved_command=json.loads((Path(report['output'])/'link-command.json').read_bytes())
    assert saved_command==report['link']
    argv=report['link']['argv']
    assert argv[:8]==[original105['tools']['ld']['path'],'-shared','-Bsymbolic','-z','defs','-z','noexecstack','-o']
    assert argv[8]==report['linked']['path'] and len(argv)==13
    assert all(Path(path).parent==Path('/proc/self/fd') and Path(path).name.isdecimal() for path in argv[9:])
    _,_,_,snapshots=_modules()
    assert report['sealed_inputs']==dict(objects=4,object_sha256=report['object_sha256'],
        seals=snapshots.ALL_SEALS,actual_linker_inputs_are_sealed_memfds=True,original_files_unchanged=True)
    assert report['new_mixed_native_gate_executed'] is False
    assert report['closure']['new_mixed_native_gate_executed'] is False
    assert report['runtime_qualified'] is False and report['guest_executions']==report['privileged_entries']==0
    assert report['full_linux_acceptance']=='HOLD'
    return report


if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-native-report',type=Path,required=True)
    parser.add_argument('--component-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    old=json.loads(args.runtime_native_report.read_bytes())
    part=json.loads(args.component_report.read_bytes())
    report=build(args.output,old,part)
    print(json.dumps(dict(status=report['status'],objects=report['closure']['object_count'],
        metadata_records=report['closure']['typed_metadata_record_count'],
        rel32_calls=report['closure']['external_relocation_count'],new_mixed_native_gate_executed=False,
        privileged_entries=0,report=str(args.output/'report.json')),sort_keys=True))
