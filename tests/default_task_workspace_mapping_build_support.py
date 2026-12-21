#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict complete-object compilation of private dual-root workspace table data."""
from __future__ import annotations
import argparse,ast,hashlib,json,re,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import default_task_workspace_memory_build_support as ram
import default_task_domain_paging_build_support as paging
import default_task_workspace_mapping_boot_binding as boot_binding
import disk_init_exec_start_build_support as foundation
from hia_link_views_support import abi_records
owner=paging.owner
sha,identity,elf=foundation.sha,foundation.identity,foundation.elf
disjoint,views,stack,unified=foundation.disjoint,foundation.views,foundation.stack,foundation.unified
write_json=foundation.write_json
SOURCE=ROOT/'src/default_task_workspace_mapping.hepta'
ABI=ROOT/'compatibility/default-task-workspace-mapping-abi.json'
DOC=ROOT/'docs/native-default-task-workspace-mapping.md'
WORKFLOW=ROOT/'.github/workflows/native-default-task-workspace-mapping-compile.yml'
COMPILE_DOC=ROOT/'docs/native-default-task-workspace-mapping-compile.md'
SCHEMA='heptakernel.default-task-workspace-mapping-native.v1'
LINK_SCHEMA='heptakernel.default-task-workspace-mapping-static-link.v1'
SOURCE_SHA256='26f81c9e464e4739b05dd2f599c7661cd70247e55a2f865e6fde39bee3e4b476'
ABI_SHA256='3fb3598a80648fdce88519ae29df0ae470145096f31c3fc9641d991cd3b1045f'
CALLER_EXPORTS=('native_default_task_workspace_mapping_prepare','native_default_task_workspace_mapping_check')
IMPORTS=('native_default_task_domain_paging_check','native_default_task_workspace_check')
LINK_ORDER=('caller','workspace_ram','initial_paging','domain_owner','e820','reservation')
ROLE_EXPORTS=dict(caller=CALLER_EXPORTS,workspace_ram=ram.CALLER_EXPORTS,
    initial_paging=paging.CALLER_EXPORTS,domain_owner=owner.EXPORTS,
    e820=ram.ROLE_EXPORTS['e820'],reservation=ram.ROLE_EXPORTS['reservation'])
EXPORTS=tuple(name for role in LINK_ORDER for name in ROLE_EXPORTS[role])
ROLE_SOURCES=dict(caller=SOURCE,workspace_ram=ram.SOURCE,initial_paging=paging.SOURCE,
    domain_owner=owner.SOURCE,e820=ram.ROLE_SOURCES['e820'],reservation=ram.ROLE_SOURCES['reservation'])
ROLE_COMPILERS=dict(caller='disjoint',workspace_ram='disjoint',initial_paging='disjoint',
    domain_owner='disjoint',e820='views',reservation='views')
ROLE_IMPORT_SITES=dict(caller=[IMPORTS[0],IMPORTS[0],IMPORTS[1]],
    workspace_ram=list(ram.ROLE_IMPORT_SITES['caller']),initial_paging=list(paging.IMPORTS),
    domain_owner=[],e820=[],reservation=[])
RECORDS=[
 [CALLER_EXPORTS[0],2,[6,7,7],1,14,6,0,1],
 [CALLER_EXPORTS[1],2,[6,6,7],1,14,6,0,1],
 [IMPORTS[0],1,[6,6,6],1,10,6,2,1],
 [IMPORTS[1],1,[6,6,7],1,14,6,1,1]]
ROLE_RECORDS=dict(caller=RECORDS,workspace_ram=ram.RECORDS,initial_paging=paging.RECORDS,
    domain_owner=owner.RECORDS,e820=ram.ROLE_RECORDS['e820'],reservation=ram.ROLE_RECORDS['reservation'])
FALSE_SCOPE=('runtime_qualified','hardware_firmware_provenance_qualified',
    'exclusive_bootstrap_authority_qualified','physical_RAM_ownership_qualified',
    'exclusive_workspace_lease_qualified','mapping_activated','retirement_qualified',
    'old_vm_consumers_compatible','resident_fit_proved','full_image_four_stack_proofs_done',
    'subject_library_loaded','ordinary_data_admission_behavior_qualified',
    'hardware_guard_pages_qualified','both_actual_CR3_roots_bound',
    'task_current_authority_qualified','physical_zero_before_retain_qualified')
ZERO_SCOPE=('component_entry_calls','original_provider_entry_calls','subject_entry_calls',
    'physical_page_accesses','physical_zero_completions','physical_publications','live_commits',
    'privileged_subject_operations','guest_executions','new_deliberate_faults',
    'new_protected_memory_probes','modified_machine_code_executions','syscall_completions',
    'actual_cr3_writes','actual_tlb_invalidations','actual_table_installs','workspace_leases')
ORIGINAL_BUILDER_IDENTITIES=json.loads("{\"tests/default_task_workspace_memory_build_support.py\":{\"bytes\":67684,\"sha256\":\"43189778ac4d48cea7ac2e7cca4be2187935f3d3025d98b6510f13f8df1deea7\",\"git_blob_sha1\":\"f7825f24f78c49a2a6a1af2acde5904daab17159\"},\"tests/default_task_domain_paging_build_support.py\":{\"bytes\":38450,\"sha256\":\"d6c8b699a203cd2fe691c7cf9907c61345668faf07ba51f0194cfaed9ca0c72a\",\"git_blob_sha1\":\"5bc30c9157912879fdbdd2bfa6f383eca929f3c9\"},\"tests/default_task_domain_owner_build_support.py\":{\"bytes\":32633,\"sha256\":\"68c8ae64c8a7e9c3c37ce1adabc11b4406b594e0d32eb2ab75f6e99b0f8da2f2\",\"git_blob_sha1\":\"6de204b329815d1923d7d59b24c9e30c00dac158\"}}")
EXPECTED_LITERAL_LOANS=json.loads("[{\"function\":\"wp_paging0\",\"block\":\"invoke\",\"name\":\"config\",\"root\":\"packet\",\"type\":\"readbuf\",\"offset\":40960,\"bytes\":64,\"declared_owner_bytes\":221696,\"end\":41024},{\"function\":\"wp_paging0\",\"block\":\"invoke\",\"name\":\"context\",\"root\":\"packet\",\"type\":\"readbuf\",\"offset\":41024,\"bytes\":65600,\"declared_owner_bytes\":221696,\"end\":106624},{\"function\":\"wp_paging0\",\"block\":\"invoke\",\"name\":\"image\",\"root\":\"packet\",\"type\":\"readbuf\",\"offset\":106624,\"bytes\":24704,\"declared_owner_bytes\":221696,\"end\":131328},{\"function\":\"wp_paging1\",\"block\":\"invoke\",\"name\":\"config\",\"root\":\"packet\",\"type\":\"readbuf\",\"offset\":131328,\"bytes\":64,\"declared_owner_bytes\":221696,\"end\":131392},{\"function\":\"wp_paging1\",\"block\":\"invoke\",\"name\":\"context\",\"root\":\"packet\",\"type\":\"readbuf\",\"offset\":131392,\"bytes\":65600,\"declared_owner_bytes\":221696,\"end\":196992},{\"function\":\"wp_paging1\",\"block\":\"invoke\",\"name\":\"image\",\"root\":\"packet\",\"type\":\"readbuf\",\"offset\":196992,\"bytes\":24704,\"declared_owner_bytes\":221696,\"end\":221696},{\"function\":\"wp_pair\",\"block\":\"invoke\",\"name\":\"left\",\"root\":\"packet\",\"type\":\"readbuf\",\"offset\":40960,\"bytes\":64,\"declared_owner_bytes\":221696,\"end\":41024},{\"function\":\"wp_pair\",\"block\":\"invoke\",\"name\":\"right\",\"root\":\"packet\",\"type\":\"readbuf\",\"offset\":131328,\"bytes\":64,\"declared_owner_bytes\":221696,\"end\":131392},{\"function\":\"wp_ram\",\"block\":\"invoke\",\"name\":\"boot\",\"root\":\"packet\",\"type\":\"readbuf\",\"offset\":0,\"bytes\":16384,\"declared_owner_bytes\":221696,\"end\":16384},{\"function\":\"wp_ram\",\"block\":\"invoke\",\"name\":\"record\",\"root\":\"packet\",\"type\":\"readbuf\",\"offset\":16384,\"bytes\":24576,\"declared_owner_bytes\":221696,\"end\":40960},{\"function\":\"wp_snapshot_matches\",\"block\":\"start\",\"name\":\"saved\",\"root\":\"record\",\"type\":\"readbuf\",\"offset\":256,\"bytes\":221696,\"declared_owner_bytes\":271104,\"end\":221952},{\"function\":\"wp_tables_match\",\"block\":\"start\",\"name\":\"old0\",\"root\":\"input\",\"type\":\"readbuf\",\"offset\":106624,\"bytes\":24576,\"declared_owner_bytes\":221696,\"end\":131200},{\"function\":\"wp_tables_match\",\"block\":\"start\",\"name\":\"new0\",\"root\":\"record\",\"type\":\"readbuf\",\"offset\":221952,\"bytes\":24576,\"declared_owner_bytes\":271104,\"end\":246528},{\"function\":\"wp_tables_match\",\"block\":\"second\",\"name\":\"old1\",\"root\":\"q\",\"type\":\"readbuf\",\"offset\":196992,\"bytes\":24576,\"declared_owner_bytes\":221696,\"end\":221568},{\"function\":\"wp_tables_match\",\"block\":\"second\",\"name\":\"new1\",\"root\":\"r\",\"type\":\"readbuf\",\"offset\":246528,\"bytes\":24576,\"declared_owner_bytes\":271104,\"end\":271104},{\"function\":\"wp_materialize\",\"block\":\"start\",\"name\":\"snapshot\",\"root\":\"record\",\"type\":\"mutbuf\",\"offset\":256,\"bytes\":221696,\"declared_owner_bytes\":271104,\"end\":221952},{\"function\":\"wp_materialize\",\"block\":\"start\",\"name\":\"old0\",\"root\":\"input\",\"type\":\"readbuf\",\"offset\":106624,\"bytes\":24576,\"declared_owner_bytes\":221696,\"end\":131200},{\"function\":\"wp_materialize\",\"block\":\"start\",\"name\":\"new0\",\"root\":\"record\",\"type\":\"mutbuf\",\"offset\":221952,\"bytes\":24576,\"declared_owner_bytes\":271104,\"end\":246528},{\"function\":\"wp_materialize\",\"block\":\"start\",\"name\":\"old1\",\"root\":\"input\",\"type\":\"readbuf\",\"offset\":196992,\"bytes\":24576,\"declared_owner_bytes\":221696,\"end\":221568},{\"function\":\"wp_materialize\",\"block\":\"start\",\"name\":\"new1\",\"root\":\"record\",\"type\":\"mutbuf\",\"offset\":246528,\"bytes\":24576,\"declared_owner_bytes\":271104,\"end\":271104}]")

def composition(roles):
    roles=tuple(roles);assert roles==LINK_ORDER,roles
    exports=tuple(name for role in roles for name in ROLE_EXPORTS[role])
    assert len(roles)==6 and len(exports)==len(set(exports))==11
    assert sum(len(ROLE_RECORDS[role]) for role in roles)==16
    assert sum(len(ROLE_IMPORT_SITES[role]) for role in roles)==6
    assert sum(32+320*len(ROLE_RECORDS[role]) for role in roles)==5312
    return dict(roles=roles,exports=exports,objects=6,records=16,relocations=6,export_count=11,metadata_bytes=5312)

def source_paths():
    c=json.loads(ABI.read_bytes())
    preserved=[c['unchanged_old_contracts'][name]['path']
        for name in ('boot_source','linker','old_user_paging','old_retirement','old_zero','old_publisher','old_VM')]
    paths={SOURCE,ABI,DOC,WORKFLOW,COMPILE_DOC,Path(__file__).resolve(),
        *(ROOT/name for name in preserved),ROOT/boot_binding.LEGACY_PATH,
        *ram.source_paths(),*paging.source_paths(),
        ROOT/'.github/workflows/native-default-task-domain-paging-compile.yml',
        ROOT/'docs/native-default-task-domain-paging-compile.md',
        ROOT/'.github/workflows/native-default-task-domain-owner-compile.yml',
        ROOT/'docs/native-default-task-domain-owner-compile.md',
        ROOT/'compatibility/hia-toolchain-lock.json',*ROLE_SOURCES.values(),
        *views.input_paths(),*stack.source_paths(),*disjoint.input_paths(),*unified.prelink_input_paths()}
    pending=[Path(__file__).resolve()];seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[alias.name for alias in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+alias.name for alias in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tools'/suffix,ROOT/'tests'/suffix):
                    if candidate.is_file():pending.append(candidate)
    return sorted(paths|seen)

def function_bytes(raw,name):
    start=re.search(rb'(?m)^fn '+re.escape(name.encode())+rb'\(',raw)
    assert start is not None,name
    end=raw.find(b'\nfn ',start.start()+1)
    return raw[start.start():len(raw) if end<0 else end].rstrip()

def python_function_bytes(raw,name):
    start=re.search(rb'(?m)^def '+re.escape(name.encode())+rb'\(',raw)
    assert start is not None,name
    end=raw.find(b'\ndef ',start.start()+1)
    return raw[start.start():len(raw) if end<0 else end].rstrip()

def bytes_identity(raw):
    return dict(bytes=len(raw),sha256=sha(raw),
        git_blob_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())

def source_row(row):
    path=ROOT/row['path'];assert path.resolve().is_relative_to(ROOT) and path.is_file()
    assert bytes_identity(path.read_bytes())=={k:row[k] for k in ('bytes','sha256','git_blob_sha1')}
    return dict(identity(path),git_blob_sha1=row['git_blob_sha1'])

def role_source(role):
    assert role in LINK_ORDER
    return ram.role_source(role) if role in ('e820','reservation') else ROLE_SOURCES[role].read_bytes()

def literal_loan_inventory(raw):
    """Bind the twenty exact source loans; this is not native execution."""
    bodies=[(name.decode(),function_bytes(raw,name.decode()))
        for name in re.findall(rb'(?m)^fn (\w+)\(',raw)]
    found=[]
    expected={(row['function'],row['block'],row['name']):row for row in EXPECTED_LITERAL_LOANS}
    assert len(expected)==len(EXPECTED_LITERAL_LOANS)==20
    for name,body in bodies:
        constants={};active={};block=None
        for line in body.decode().splitlines():
            if line.startswith('block '):
                assert not active,(name,block,active)
                block=line[6:line.index('(')];constants={}
            match=re.fullmatch(r'  (\w+):usize = const\(\) \{"value":(\d+)\}',line)
            if match:constants[match[1]]=int(match[2])
            match=re.fullmatch(r'  (\w+):(readbuf|mutbuf) = borrow\.(read_range|mut_range)\((\w+),(\w+),(\w+)\)',line)
            if match:
                loan,kind,operation,parent,offset,length=match.groups()
                assert block is not None and loan not in active
                assert (kind,operation) in (('readbuf','read_range'),('mutbuf','mut_range'))
                assert offset in constants and length in constants
                prior=expected[(name,block,loan)]
                lo,size=constants[offset],constants[length]
                row=dict(function=name,block=block,name=loan,root=parent,type=kind,
                    offset=lo,bytes=size,declared_owner_bytes=prior['declared_owner_bytes'],end=lo+size)
                assert row==prior and 0<=lo<lo+size<=row['declared_owner_bytes']
                for sibling in active.values():
                    if sibling['root']==parent and 'mutbuf' in (sibling['type'],kind):
                        assert row['end']<=sibling['offset'] or sibling['end']<=lo
                active[loan]=row;found.append(row)
            match=re.fullmatch(r'  _ = loan\.end\((\w+)\)',line)
            if match:
                assert match[1] in active,(name,block,match[1])
                del active[match[1]]
        assert not active,(name,active)
    assert found==EXPECTED_LITERAL_LOANS
    assert len(re.findall(rb'=\s*borrow\.\w+\(',raw))==raw.count(b'loan.end(')==len(found)==20
    return found

def builder_derivation_binding():
    """Keep the original gate, ELF, whole-text and aggregate-stack algorithms."""
    prior=Path(ram.__file__).read_bytes();current=Path(__file__).read_bytes()
    exact=["function_bytes","python_function_bytes","bytes_identity","source_row","inspect_object","text_bindings","snapshot_sources","verify_sources","output_files","verify_outputs","verify_environment","static_report","verify_scope","verify_compiles","bind_graph","verify_graph"]
    result=[]
    for name in exact:
        before=python_function_bytes(prior,name);after=python_function_bytes(current,name)
        assert after==before,name
        result.append(dict(function=name,original=bytes_identity(before),current=bytes_identity(after),exact_complete_body=True))
    transforms={
        'compile_source':[("name='default-task-workspace-memory'","name='default-task-workspace-mapping'")],
        'admit_and_link_static':[(
            'the explicitly enumerated one- or three-object subjects use this static-only link; no CDLL is constructed',
            'the complete six-object subject graph uses this static-only link; no CDLL is constructed')],
        'measure_stack':[('heptakernel.default-task-workspace-memory-stack.v1','heptakernel.default-task-workspace-mapping-stack.v1')]}
    adapted=[]
    for name,changes in transforms.items():
        before=python_function_bytes(prior,name);after=python_function_bytes(current,name);expected=before
        for old,new in changes:
            assert expected.count(old.encode())==1
            expected=expected.replace(old.encode(),new.encode(),1)
        assert after==expected,name
        reverse=after
        for old,new in reversed(changes):
            assert reverse.count(new.encode())==1
            reverse=reverse.replace(new.encode(),old.encode(),1)
        assert reverse==before,name
        adapted.append(dict(function=name,original=bytes_identity(before),current=bytes_identity(after),
            changes=[list(pair) for pair in changes],complete_forward_and_inverse_equal=True))
    return dict(original_builder=identity(Path(ram.__file__)),exact_functions=result,adapted_functions=adapted,
        gate_algorithm_unchanged=True,whole_text_and_metadata_algorithm_unchanged=True,
        all_export_aggregate_stack_algorithm_unchanged=True)

def source_binding():
    raw=SOURCE.read_bytes();abi=ABI.read_bytes();c=json.loads(abi)
    assert sha(raw)==SOURCE_SHA256 and sha(abi)==ABI_SHA256
    assert c['schema']=='heptakernel.default-task-workspace-mapping-abi.v1'
    assert c['source']==str(SOURCE.relative_to(ROOT)) and c['source_bytes']==len(raw)==28913
    assert c['source_sha256']==SOURCE_SHA256 and c['source_git_blob_sha1']==bytes_identity(raw)['git_blob_sha1']
    assert c['profile']=='hepta.hia.program.disjoint.v1'
    assert c['exports']=={
        CALLER_EXPORTS[0]:dict(arguments=['input:readbuf','record:mutbuf','ramwork:mutbuf'],
            root_bytes=[221696,271104,24576],register_words=6,result='u64',effects=['read','write','trap']),
        CALLER_EXPORTS[1]:dict(arguments=['input:readbuf','record:readbuf','ramwork:mutbuf'],
            root_bytes=[221696,271104,24576],register_words=6,result='u64',effects=['read','write','trap'])}
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(CALLER_EXPORTS).encode()+b')\n')
    assert re.findall(rb'(?m)^import (\w+)\(',raw)==[name.encode() for name in IMPORTS]
    assert [raw.count(b'{"function":"'+name.encode()+b'"}') for name in IMPORTS]==[2,1]
    provenance=ram.builder_basis.binding(ROOT,live_memory_builder=ram.ORIGINAL_MEMORY_BUILDER,
        live_workspace_builder=Path(ram.__file__))
    resolved_builders={name:(ram.builder_basis.basis_row(dict(path=name,**row),provenance,workspace=True)
        if name==ram.builder_basis.WORKSPACE_PATH else source_row(dict(path=name,**row)))
        for name,row in ORIGINAL_BUILDER_IDENTITIES.items()}
    assert Path(ram.__file__).resolve()==ROOT/'tests/default_task_workspace_memory_build_support.py'
    assert Path(paging.__file__).resolve()==ROOT/'tests/default_task_domain_paging_build_support.py'
    assert Path(owner.__file__).resolve()==ROOT/'tests/default_task_domain_owner_build_support.py'
    assert ram.foundation is paging.foundation is owner.foundation is foundation
    builder_derivation=builder_derivation_binding()
    original_ram=ram.source_binding();original_paging=paging.source_binding()
    assert original_ram['builder_source_provenance']==provenance
    assert original_paging['original_owner_source_binding']['source']==identity(owner.SOURCE)
    assert (ram.SOURCE_SHA256,ram.ABI_SHA256)==(
        '5dcf845ad4698685c0b9fc055e77bc38483063aee64b2354dd135e0057c9650b',
        '0b9dcea200c6f0b8c6a1413d3c247d6cf68afb4decac44eb2c34e80f0969445c')
    assert (paging.SOURCE_SHA256,paging.ABI_SHA256)==(
        '4b3ba831adf97762c888634013d50a544350a763bb68fa4d10bc27fdadb5018f',
        '1da30dc4ff90908262368bed2d2eea9a380f253dcde62f0376c52474112c7854')
    assert owner.EXPORTS==('native_default_task_domain_owner_init','native_default_task_domain_owner_check','native_default_task_pair_owner_check')
    assert c['planned_graph']==dict(objects=6,caller_records=4,caller_exports=2,caller_imports=2,
        caller_external_call_sites=3,records=16,relocations=6,total_exports=11,preserved_provider_exports=9,
        metadata_bytes=5312,
        records_by_role=dict(caller=4,workspace_ram=4,initial_paging=3,domain_owner=3,e820=1,reservation=1),
        relocations_by_role=dict(caller=3,workspace_ram=2,initial_paging=1,domain_owner=0,e820=0,reservation=0),
        metadata_by_role=dict(caller=1312,workspace_ram=1312,initial_paging=992,domain_owner=992,e820=352,reservation=352),
        native_gate_capacity=24,privileged_imports=0,measured=False,all_complete_provider_exports_retained=True)
    assert c['imports'][0]['symbol']==IMPORTS[0] and c['imports'][1]['symbol']==IMPORTS[1]
    assert [(row['arguments'],row['root_bytes'],row['result'],row['effects'],row['static_call_sites'])
        for row in c['imports']]==[
            (['readbuf','readbuf','readbuf'],[64,65600,24704],'u64',['read','trap'],['wp_paging0','wp_paging1']),
            (['readbuf','readbuf','mutbuf'],[16384,24576,24576],'u64',['read','write','trap'],['wp_ram'])]
    dependencies={}
    for row in c['whole_object_dependencies']:
        role=row['role'];assert role in LINK_ORDER[1:] and role not in dependencies
        assert row['whole_object_required'] is True and row['object_sha256'] is None
        assert tuple(row['exports'])==ROLE_EXPORTS[role]
        assert (row['records'],row['relocations'],row['metadata_bytes'])==(
            len(ROLE_RECORDS[role]),len(ROLE_IMPORT_SITES[role]),32+320*len(ROLE_RECORDS[role]))
        for field in ('source','abi'):
            if field in row:
                item=row[field];assert bytes_identity((ROOT/item['path']).read_bytes())==dict(
                    bytes=item['bytes'],sha256=item['sha256'],git_blob_sha1=item['git_blob'])
        assert ROOT/row['source']['path']==ROLE_SOURCES[role]
        if role in ('e820','reservation'):
            assert bytes_identity(role_source(role))==row['adapted_source']
            original=ram.provider_source_binding(role)
            assert original['only_header_export_and_first_definition_adapted'] is True
            assert original['inverse_complete_original_source_equal'] is True
        dependencies[role]=row
    assert set(dependencies)==set(LINK_ORDER)-{'caller'}
    assert c['imports'][0]['source']==dependencies['initial_paging']['source']
    assert c['imports'][0]['abi']==dependencies['initial_paging']['abi']
    assert c['imports'][1]['source']==dependencies['workspace_ram']['source']
    assert c['imports'][1]['abi']==dependencies['workspace_ram']['abi']
    def layout(rows,size):
        cursor=0
        for row in rows:
            assert row['offset']==cursor and row['bytes']>0 and row['end']==cursor+row['bytes']
            cursor=row['end']
        assert cursor==size
    layout(c['input']['regions'],221696);layout(c['record']['regions'],271104)
    assert [(r['offset'],r['bytes']) for r in c['input']['regions']]==[
        (0,16384),(16384,24576),(40960,64),(41024,65600),(106624,24704),
        (131328,64),(131392,65600),(196992,24704)]
    assert [(r['offset'],r['bytes']) for r in c['record']['regions']]==[
        (0,256),(256,221696),(221952,24576),(246528,24576)]
    assert c['input']['bytes']==221696 and c['record']['bytes']==271104
    assert c['input']['all_bytes_retained_in_output_snapshot'] is c['record']['snapshot_covers_all_221696_input_bytes'] is True
    assert c['input']['initial_stage_only'] is c['input']['no_old_receipt_is_attached_to_changed_table_data'] is True
    assert (c['input']['context_prefix_bytes'],c['input']['complete_numeric_context_extent_bytes'])==(65600,122880)
    assert c['record']['magic_u64']=='3544421199847377736' and c['record']['magic_ascii']=='HKDWMP01'
    assert int.from_bytes(b'HKDWMP01','little')==int(c['record']['magic_u64'])
    headers=c['record']['header_words'];assert len(headers)==32
    assert [(r['index'],r['offset']) for r in headers]==[(i,i*8) for i in range(32)]
    assert [r.get('input_at') for r in headers[16:19]]==[40984,131352,40976]
    constants=[3544421199847377736,1,271104,221696,2,6,3072,256,6422528,7471104,6418432,7475200,
        9223372036854775811,256,221952,246528,None,None,None,24704,128,24576,32,288,0,0,0,0,0,0,0,0]
    assert all(row.get('value')==str(value) for row,value in zip(headers,constants,strict=True) if value is not None)
    assert c['record']['ready_or_install_permission_field_present'] is False
    assert c['record']['magic_is_only_a_data_format_identifier'] is c['record']['record_is_not_a_CR3_root_or_actual_physical_binding'] is True
    workspace=c['workspace'];relation=c['mapping_relation'];pair=c['pair_numeric_admission']
    assert (workspace['payload_first'],workspace['payload_last'],workspace['payload_bytes'],workspace['payload_pages'])==(0x620000,0x720000,1048576,256)
    assert (workspace['reservation_first'],workspace['reservation_last'],workspace['reservation_bytes'],workspace['reservation_pages'])==(0x61f000,0x721000,1056768,258)
    assert workspace['global_payload_word_indices']==[1568,1824] and workspace['global_guard_word_indices']==[1567,1824]
    assert workspace['low_pt_payload_indices']==[32,288] and workspace['leaf_flags_u64']=='9223372036854775811'
    assert workspace['leaf_flags']=={'present':True,'writable':True,'user':False,'nx':True,'accessed':False,'dirty':False,'global':False}
    assert workspace['physical_address_fields_are_data'] is workspace['no_actual_page_walk_or_access'] is True
    assert (relation['changed_words_per_task'],relation['preserved_words_per_task'],relation['complete_table_words_for_both_tasks'])==(256,2816,6144)
    assert relation['all_original_17_patches_preserved'] is relation['all_existing_parent_words_preserved'] is True
    assert relation['guards_preserved'] is relation['all_original_absent_entries_outside_payload_preserved'] is True
    assert relation['accessed_dirty_normalization'] is False and relation['initial_pre_activation_data_only'] is True
    assert relation['does_not_rebuild_live_anonymous_mappings'] is relation['does_not_relocate_table_parent_addresses'] is True
    assert pair['cross_pairs']==16 and pair['per_task_resources']==[
        dict(name='image_with_receipt',config_offset=24,bytes=24704),
        dict(name='copy',config_offset=32,bytes=8192),
        dict(name='private_guard_backing',config_offset=40,bytes=4096),
        dict(name='complete_context',config_offset=48,bytes=122880)]
    assert pair['original_6_internal_resource_pairs_per_task_rechecked_by_original_paging'] is True
    assert pair['protected_task_identity_not_derived_from_slot'] is pair['distinct_declared_CR3_roots_not_hardware_evidence'] is True
    assert c['order']['all_prepare_status_refusals_before_first_record_write'] is True
    assert c['order']['imports_after_first_record_write']==0 and c['order']['check_mutates_input_or_record'] is False
    assert c['order']['ramwork_can_contain_complete_or_partial_original_RAM_recomputation'] is True
    assert c['order']['previous_record_not_cleared_on_refusal'] is c['order']['stale_success_magic_does_not_authorize_use_after_a_failed_call'] is True
    assert [c['returns'][name] for name in ('success','EINVAL_u64','EIO_u64','EAGAIN_u64')]==[
        '0','18446744073709551594','18446744073709551611','18446744073709551605']
    assert c['returns']['arbitrary_nonstandard_import_status_native_coverage_claimed'] is False
    bodies=c['derivation']['all_functions'];names=re.findall(rb'(?m)^fn (\w+)\(',raw)
    assert len(bodies)==len(names)==27 and len(set(names))==27
    assert [row['function'].encode() for row in bodies]==names
    all_functions=[]
    for row in bodies:
        body=function_bytes(raw,row['function'])
        assert body.endswith(b'\nend') and len(body)==row['bytes'] and sha(body)==row['sha256']
        all_functions.append(dict(row,git_blob_sha1=bytes_identity(body)['git_blob_sha1']))
    derived=[]
    renames=c['derivation']['rename_map']
    assert renames==dict(wm_word='wp_word',wm_put='wp_put',wm_clear='wp_clear',
        wm_copy='wp_copy',wm_equal='wp_equal',pg_disjoint='wp_disjoint')
    for row in c['derivation']['exact_renamed_helpers']:
        source=(ROOT/row['source']).read_bytes();prior=row['source_identity']
        assert bytes_identity(source)==dict(bytes=prior['bytes'],sha256=prior['sha256'],git_blob_sha1=prior['git_blob'])
        before=function_bytes(source,row['original_function']);after=function_bytes(raw,row['function'])
        assert dict(bytes=len(before),sha256=sha(before))==row['original_identity']
        assert dict(bytes=len(after),sha256=sha(after))==row['derived_identity']
        expected=before.replace(b'fn '+row['original_function'].encode()+b'(',b'fn '+row['function'].encode()+b'(',1)
        for old,new in renames.items():expected=expected.replace(b'{"function":"'+old.encode()+b'"}',b'{"function":"'+new.encode()+b'"}')
        reverse=after.replace(b'fn '+row['function'].encode()+b'(',b'fn '+row['original_function'].encode()+b'(',1)
        for old,new in renames.items():reverse=reverse.replace(b'{"function":"'+new.encode()+b'"}',b'{"function":"'+old.encode()+b'"}')
        assert after==expected and before==reverse
        derived.append(dict(function=row['function'],original_function=row['original_function'],
            original_identity=bytes_identity(before),derived_identity=bytes_identity(after),complete_forward_and_inverse_equal=True))
    assert len(derived)==6 and len(c['derivation']['new_functions'])==21
    assert {r['function'] for r in bodies}=={r['function'] for r in derived}|{r['function'] for r in c['derivation']['new_functions']}
    assert all(row in bodies for row in c['derivation']['new_functions'])
    loans=literal_loan_inventory(raw)
    for entry,finish in zip(CALLER_EXPORTS,('wp_prepare_finish','wp_check_finish'),strict=True):
        body=function_bytes(raw,entry)
        assert re.findall(rb'{"function":"(\w+)"}',body)==[name.encode() for name in (
            'wp_shape','wp_paging0','wp_paging1','wp_pair','wp_ram',finish)]
        assert body.count(b'buffer.len(')==3 and b'buffer.get' not in body and b'buffer.set' not in body
    for name in ('wp_paging0','wp_paging1','wp_pair','wp_ram','wp_prepare_finish','wp_check_finish'):
        body=function_bytes(raw,name)
        assert b'  ready:bool = compare.eq(status,zero)\n  branch ready ' in body
        assert body.endswith(b'block refused(prior:u64)\n  ret(prior)\nend')
    assert re.findall(rb'{"function":"(\w+)"}',function_bytes(raw,'wp_check_finish'))==[
        b'wp_header_matches',b'wp_snapshot_matches',b'wp_tables_match']
    assert re.findall(rb'{"function":"(\w+)"}',function_bytes(raw,'wp_materialize'))==[
        b'wp_clear',b'wp_copy',b'wp_fill_table',b'wp_fill_table',b'wp_header_body',b'wp_put']
    for name in ('wp_fill_table','wp_table_matches'):
        assert b'{"value":3072}' in function_bytes(raw,name)
    expected_word=function_bytes(raw,'wp_expected')
    assert b'compare.ge(index,first)' in expected_word and b'compare.lt(index,last)' in expected_word
    assert b'{"value":1568}' in expected_word and b'{"value":1824}' in expected_word
    assert b'{"value":6422528}' in expected_word and b'{"value":9223372036854775811}' in expected_word
    assert re.findall(rb'{"function":"(\w+)"}',expected_word)==[b'wp_word']
    preserved={}
    old=c['unchanged_old_contracts']
    boot_compatibility=boot_binding.source_binding(ROOT,c)
    preserved[boot_binding.LEGACY_PATH]=identity(ROOT/boot_binding.LEGACY_PATH)
    for name in ('linker','old_user_paging','old_retirement','old_zero','old_publisher','old_VM'):
        item=old[name];raw_old=(ROOT/item['path']).read_bytes()
        assert bytes_identity(raw_old)==dict(bytes=item['bytes'],sha256=item['sha256'],git_blob_sha1=item['git_blob'])
        preserved[item['path']]=identity(ROOT/item['path'])
    assert old['storage_alignment_directives']==110 and old['layout_assertions']==21
    assert old['four_stack_bytes']==dict(boot=65536,fault=16384,syscall=262144,irq=262144)
    assert old['disk_snapshot']['first']==0x800000 and old['disk_snapshot']['bytes']==4194304
    assert old['disk_snapshot']['reservation']==[0x7ff000,0xc01000] and old['disk_snapshot']['space_reclaimed_here']==0
    assert old['no_existing_source_modified'] is True and old['resident_end_limit']==0x5df000
    assert len(c['integration_blockers'])==5
    q=c['qualification']
    assert q['stack_policy']==dict(bytes=65536,multiplier=3,reserve=4096,call_return_bytes=8,
        formula='3*(8+complete native export transitive bound)+4096 <= 65536')
    assert q['all_11_complete_export_graphs_required'] is q['whole_provider_objects_and_all_exports_must_be_preserved'] is True
    assert q['standalone_stack_measured'] is q['whole_image_stack_measured'] is False
    assert q['physical_mapping_qualified'] is q['hardware_guard_pages_qualified'] is q['workspace_lease_qualified'] is q['real_boot_authority_qualified'] is False
    assert q['full_linux_acceptance']=='HOLD'
    return dict(source=identity(SOURCE),abi=identity(ABI),doc=identity(DOC),contract=c,
        original_ram_source_binding=original_ram,original_paging_source_binding=original_paging,
        exact_original_builder_identities=ORIGINAL_BUILDER_IDENTITIES,builder_derivation=builder_derivation,
        resolved_original_builder_sources=resolved_builders,current_workspace_builder=provenance['current_workspace_builder'],
        exact_derived_functions=derived,all_function_identities=all_functions,literal_loans=loans,
        complete_snapshot_bytes=221696,complete_record_bytes=271104,
        complete_original_provider_sources_preserved=True,whole_reference_object_comparison_required=True,
        current_native_hashes_not_fabricated=True,original_sources=preserved,
        boot_source_compatibility=boot_compatibility,
        old_boot_counts_describe_legacy_projection=True,
        unchanged_old_boot_storage_alignment_directives=110,unchanged_old_layout_assertions=21,
        all_6144_output_table_words_bound=True,all_17_original_patches_preserved=True,
        both_guard_words_preserved=True,old_4MiB_disk_snapshot_unchanged=True,
        planned_counts=dict(subject_object_compiles=28,original_gate_calls=6,
            reference_object_compiles=16,final_graph_object_compiles=12,
            objects=6,records=16,relocations=6,exports=11,metadata_bytes=5312),
        physical_mapping_qualified=False,workspace_lease_qualified=False,retirement_qualified=False,
        subject_entry_calls=0,guest_executions=0)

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

def compile_source(output,compiler,source,*,name='default-task-workspace-mapping'):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    compiler=Path(compiler).resolve()
    assert isinstance(source,bytes) and re.fullmatch(r'[a-z0-9][a-z0-9-]*',name)
    return unified.strict.compile_twice(compiler,output,name,source)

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
    the complete six-object subject graph uses this static-only link; no CDLL is constructed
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
    result=dict(schema='heptakernel.default-task-workspace-mapping-stack.v1',status='FAIL',library=before,exports={},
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

def snapshot_sources(output):
    inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
    for name,row in inputs.items():
        destination=output/'inputs'/name;destination.parent.mkdir(parents=True,exist_ok=True)
        raw=(ROOT/name).read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        destination.write_bytes(raw)
    return inputs

def verify_sources(result):
    output=Path(result['output']).resolve()
    assert set(result['source_inputs'])=={str(path.relative_to(ROOT)) for path in source_paths()}
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row;raw=(output/'inputs'/name).read_bytes()
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']

def output_files(output):
    return {str(path.relative_to(output)):identity(path) for path in sorted(output.rglob('*'))
        if path.is_file() and path!=output/'report.json'}

def verify_outputs(result):
    output=Path(result['output']).resolve()
    assert set(result['output_files'])=={str(path.relative_to(output)) for path in output.rglob('*')
        if path.is_file() and path!=output/'report.json'}
    for row in result['output_files'].values():assert identity(row['path'])==row

def verify_environment(result,names):
    assert set(result['compilers'])==set(names)
    for row in result['compilers'].values():assert identity(row['path'])==row
    assert set(result['tools'])=={'python','ld','nm','objdump'}
    for row in result['tools'].values():assert identity(row['path'])==row
    assert result['compilers']['core']['sha256']==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    qualifications={}
    if 'disjoint' in names:qualifications['disjoint']=disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent)
    if 'views' in names:qualifications['views']=views.validate_compiler(Path(result['compilers']['views']['path']).parent)
    assert result['compiler_qualifications']==qualifications

def static_report(schema,output):
    return dict(schema=schema,status='FAIL',output=str(output),
        **{name:False for name in FALSE_SCOPE},**{name:0 for name in ZERO_SCOPE},
        original_gate_own_fixed_native_loader_allowed=True,full_linux_acceptance='HOLD')

def verify_scope(result):
    assert all(result[name] is False for name in FALSE_SCOPE)
    assert all(result[name]==0 for name in ZERO_SCOPE)
    assert result['original_gate_own_fixed_native_loader_allowed'] is True
    assert result['full_linux_acceptance']=='HOLD'

def verify_compiles(rows,roles,compilers):
    spec=composition(roles);assert len(rows)==spec['objects']
    parent=Path(rows[0]['path']).parent
    for role,row in zip(spec['roles'],rows,strict=True):
        inspect_object(row,role)
        expected=role_source(role);path=Path(row['path']);raw=path.read_bytes()
        assert path.parent==parent and row['source_sha256']==sha(expected)
        assert path.with_suffix('.hepta').read_bytes()==expected
        assert row['compiler_sha256']==compilers[ROLE_COMPILERS[role]]['sha256']
        assert row['empty_PATH_identical_compiles']==2
        for generation in range(2):
            assert path.with_name(f'{path.stem}.compile-{generation}.stdout').read_bytes()==raw
            assert path.with_name(f'{path.stem}.compile-{generation}.stderr').read_bytes()==b''
    return parent

def bind_graph(result,output,rows,roles,core):
    spec=composition(roles);output=Path(output).resolve()
    admission=output/'admission';admission.mkdir()
    graph=admit_and_link_static(core,admission,rows,roles=roles)
    objects=Path(rows[0]['path']).parent
    result.update(graph=dict(object_paths=[row['path'] for row in rows],
        object_sha256=[row['object_sha256'] for row in rows],**graph),
        shared_library=identity(graph['linked']['path']),
        compile_files={path.name:identity(path) for path in sorted(objects.iterdir()) if path.is_file()},
        gate_files={name:identity(admission/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
        admission_files={str(path.relative_to(admission)):identity(path) for path in sorted(admission.rglob('*')) if path.is_file()},
        native_text_binding=text_bindings(rows,graph['linked']['path'],roles=roles))
    write_json(output/'report.json',result)
    try:
        result['stack']=measure_stack(graph['linked']['path'],roles=roles,receipt_path=output/'standalone-stack.json')
    finally:
        if (output/'standalone-stack.json').is_file():
            result['stack']=json.loads((output/'standalone-stack.json').read_bytes())
            write_json(output/'report.json',result)
    result['declared_composition']=dict(roles=list(spec['roles']),objects=spec['objects'],
        records=spec['records'],relocations=spec['relocations'],exports=spec['export_count'],metadata_bytes=spec['metadata_bytes'])

def verify_graph(result,rows,roles):
    spec=composition(roles);roles=spec['roles']
    parent=verify_compiles(rows,roles,result['compilers'])
    assert result['completed_object_compiles']==rows
    assert set(result['compile_files'])=={path.name for path in parent.iterdir() if path.is_file()}
    for row in result['compile_files'].values():assert identity(row['path'])==row
    graph=result['graph'];assert graph['object_paths']==[row['path'] for row in rows] and graph['object_sha256']==[row['object_sha256'] for row in rows]
    gate=graph['prelink'];assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(spec['objects'],spec['records'],spec['relocations'],24,0)
    assert gate['profile']=='heptakernel.hia-view-prelink24.v1' and gate['admitted_object_sha256']==graph['object_sha256']
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals']==15 and gate['output_bytes']==256
    assert set(result['gate_files'])=={'bundle.bin','gate-output.bin','gate-workspace.bin'}
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=result['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    admission=parent.parent/'admission';gate_lock=json.loads(unified.UNIFIED_GATE_LOCK.read_bytes())
    native_gate=gate['native_gate']
    assert native_gate['lock_sha256']==sha(unified.UNIFIED_GATE_LOCK.read_bytes())
    assert native_gate['profile']==gate_lock['profile']==gate['profile']
    assert (native_gate['object_capacity'],native_gate['abi_record_capacity'],native_gate['output_bytes'],native_gate['workspace_bytes'])==(24,1024,256,65536)
    assert native_gate['original_16_object_gate_and_locks_unchanged'] is native_gate['loaded_complete_text_unchanged'] is True
    assert native_gate['compiler_sha256']==result['compilers']['core']['sha256']==gate_lock['compiler_sha256']
    assert (admission/'gate.hepta').read_bytes()==unified.UNIFIED_GATE_SOURCE.read_bytes()
    assert sha((admission/'gate.hepta').read_bytes())==native_gate['source_sha256']==gate_lock['source_sha256']
    gate_object=(admission/'gate.o').read_bytes();assert (admission/'gate.stdout').read_bytes()==gate_object
    assert sha(gate_object)==native_gate['object_sha256']==gate_lock['object_sha256']
    gate_text=elf(gate_object)['sections']['.text']['data']
    assert elf((admission/'gate.so').read_bytes())['sections']['.text']['data']==gate_text
    assert sha(gate_text)==native_gate['loaded_complete_text_sha256']==gate_lock['text_sha256']
    assert (admission/'bundle.bin').read_bytes()==unified.bundle([Path(row['path']).read_bytes() for row in rows])
    answer=(admission/'gate-output.bin').read_bytes()
    assert len(answer)==256 and answer[:8]==b'HIALVO01' and struct.unpack_from('<3Q',answer,8)==(spec['objects'],spec['records'],spec['relocations'])
    assert list(struct.unpack_from('<'+'Q'*spec['objects'],answer,32))==gate['order'] and sorted(gate['order'])==list(range(spec['objects']))
    assert answer[32+8*spec['objects']:]==bytes(256-32-8*spec['objects']) and (admission/'gate-workspace.bin').stat().st_size==65536
    assert set(result['admission_files'])=={str(path.relative_to(admission)) for path in admission.rglob('*') if path.is_file()}
    for row in result['admission_files'].values():assert identity(row['path'])==row
    attempt=json.loads((admission/'static-link-report.json').read_bytes())
    assert attempt['schema']==LINK_SCHEMA and attempt['status']=='STATIC_LINKED'
    assert attempt['prelink']==graph['prelink'] and attempt['linked']==graph['linked']
    assert attempt['subject_library_loaded'] is False and attempt['subject_entry_calls']==0
    assert [row['label'] for row in attempt['commands']]==['subject-link','subject-undefined-symbols']
    for row in attempt['commands']:
        assert row['returncode']==0 and identity(row['stdout']['path'])==row['stdout'] and identity(row['stderr']['path'])==row['stderr']
    assert attempt['tools']=={name:result['tools'][name] for name in ('ld','nm')}
    linked=graph['linked'];assert linked['admitted_objects_match_linked_objects'] is linked['complete_linked_text_unchanged'] is True
    assert linked['subject_library_loaded'] is False and linked['subject_entry_calls']==0 and linked['undefined_symbols']==[]
    assert result['shared_library']==identity(linked['path']) and result['shared_library']['sha256']==linked['shared_sha256']
    assert result['native_text_binding']==text_bindings(rows,linked['path'],roles=roles) and result['stack']==measure_stack(linked['path'],roles=roles)
    assert linked['bindings']==[result['native_text_binding']['objects'][name] for name in spec['roles']]
    assert result['native_text_binding']['linked_file_bytes_only'] is True and result['native_text_binding']['subject_library_loaded'] is False
    assert set(result['stack']['exports'])==set(spec['exports']) and result['stack']['required_stack_bytes']<=65536
    assert result['stack']['all_declared_complete_export_graphs_analyzed'] is True
    assert result['stack']['complete_export_count']==result['stack']['export_analysis_attempts']==spec['export_count']
    assert result['stack']['all_declared_export_analyses_attempted'] is True
    assert result['stack']['aggregate_rejection_after_all_export_attempts'] is True
    assert result['stack']['analysis_failures']==result['stack']['policy_failures']=={}
    assert result['stack']['external_call_return_bytes']==8
    assert all(row['status']=='PASS' and row['complete_graph_analyzed'] is True and row['policy_passed'] is True
        for row in result['stack']['exports'].values())
    assert result['declared_composition']==dict(roles=list(roles),objects=spec['objects'],
        records=spec['records'],relocations=spec['relocations'],exports=spec['export_count'],metadata_bytes=spec['metadata_bytes'])
    assert json.loads((parent.parent/'standalone-stack.json').read_bytes())==result['stack']
    return result

def reference_reports(result):
    output=Path(result['output']).resolve()
    stored=result['original_component_references'];assert set(stored)=={'ram','paging'}
    reports={}
    for name,module in (('ram',ram),('paging',paging)):
        row=stored[name];path=output/(name+'-reference')/'report.json'
        assert Path(row['report']['path'])==path and identity(path)==row['report']
        report=module.verify(json.loads(path.read_bytes()))
        assert report['output']==str(path.parent)
        compiler_names=('core','disjoint','views') if name=='ram' else ('core','disjoint')
        assert report['compilers']=={key:result['compilers'][key] for key in compiler_names}
        assert report['tools']==result['tools']
        expected_qualifications={key:result['compiler_qualifications'][key] for key in compiler_names if key!='core'}
        assert report['compiler_qualifications']==expected_qualifications
        assert row['source_binding']==report['binding']
        assert row['subject_library_loaded'] is report['subject_library_loaded'] is False
        assert row['subject_entry_calls']==report['subject_entry_calls']==0
        assert row['preservation_basis']=='fresh complete original graphs with unchanged standalone verifiers'
        reports[name]=report
    assert (reports['ram']['total_subject_object_compiles'],reports['ram']['original_native_gate_calls_with_subject_inputs'])==(10,3)
    assert (reports['paging']['component_empty_PATH_compiles'],reports['paging']['reference_empty_PATH_compiles'],
        reports['paging']['original_native_gate_calls_with_subject_inputs'])==(4,2,2)
    references=dict(workspace_ram=reports['ram']['caller'],e820=reports['ram']['e820'],reservation=reports['ram']['reservation'],
        initial_paging=reports['paging']['caller'],domain_owner=reports['paging']['owner'])
    assert set(references)==set(LINK_ORDER)-{'caller'}
    for name,report in reports.items():
        roles=('workspace_ram','e820','reservation') if name=='ram' else ('initial_paging','domain_owner')
        assert stored[name]['complete_objects']=={role:references[role] for role in roles}
        for role in roles:
            row=references[role]
            assert Path(row['path']).is_relative_to(output/(name+'-reference'))
            assert row['source_sha256']==sha(role_source(role))
            inspect_object(row,role)
    return reports,references

def count_inventory(result):
    """Reread all six graph receipts and all twenty-eight distinct compile pairs."""
    output=Path(result['output']).resolve()
    component={name:json.loads(Path(row['report']['path']).read_bytes())
        for name,row in result['original_component_references'].items()}
    assert set(component)=={'ram','paging'}
    ram_report=component['ram'];paging_report=component['paging']
    e820=json.loads(Path(ram_report['original_provider_references']['e820']['report']['path']).read_bytes())
    reservation=json.loads(Path(ram_report['original_provider_references']['reservation']['report']['path']).read_bytes())
    own=json.loads(Path(paging_report['original_owner_reference']['report']['path']).read_bytes())
    stages=[
        ('e820-reference',e820,['object'],(1,1,0),('boot_native_e820',)),
        ('reservation-reference',reservation,['object'],(1,1,0),('boot_native_reservation',)),
        ('ram-reference',ram_report,list(ram.LINK_ORDER),(3,6,2),ram.EXPORTS),
        ('owner-reference',own,['caller'],(1,3,0),owner.EXPORTS),
        ('paging-reference',paging_report,list(paging.LINK_ORDER),(2,6,1),paging.EXPORTS),
        ('combined',result,list(LINK_ORDER),(6,16,6),EXPORTS)]
    graphs=[];compiles=[];object_paths=[]
    for label,report,keys,expected,exports in stages:
        assert report['status']=='COMPILED'
        rows=[report[key] for key in keys];gate=report['graph']['prelink']
        assert [row['path'] for row in rows]==report['graph']['object_paths']
        assert (gate['objects'],gate['records'],gate['relocations'])==expected
        assert gate['code']==0 and gate['object_capacity']==24
        assert report['subject_library_loaded'] is False and report['subject_entry_calls']==0
        assert gate['admitted_object_sha256']==[row['object_sha256'] for row in rows]
        assert set(report['stack']['exports'])==set(exports)
        for bound in report['stack']['exports'].values():
            assert bound['with_one_call_return_bytes']==bound['export_stack_bytes']+8
            assert bound['required_stack_bytes']==3*bound['with_one_call_return_bytes']+4096<=65536
        graphs.append(dict(label=label,objects=expected[0],records=expected[1],relocations=expected[2],
            exports=list(exports),object_paths=[row['path'] for row in rows],
            gate_input=report['gate_files']['bundle.bin'],gate_output=report['gate_files']['gate-output.bin'],
            native_gate_object_sha256=gate['native_gate']['object_sha256'],complete_stack=report['stack']))
        for field in ('bundle.bin','gate-output.bin','gate-workspace.bin'):
            evidence=report['gate_files'][field];assert identity(evidence['path'])==evidence
        for row in rows:
            path=Path(row['path']);raw=path.read_bytes();assert sha(raw)==row['object_sha256']
            assert path.is_relative_to(output) and row['empty_PATH_identical_compiles']==2
            source=path.with_suffix('.hepta');assert sha(source.read_bytes())==row['source_sha256']
            object_paths.append(str(path))
            for generation in range(2):
                stdout=path.with_name(f'{path.stem}.compile-{generation}.stdout')
                stderr=path.with_name(f'{path.stem}.compile-{generation}.stderr')
                assert stdout.read_bytes()==raw and stderr.read_bytes()==b''
                compiles.append(dict(graph=label,generation=generation,source=identity(source),
                    object=identity(path),stdout=identity(stdout),stderr=identity(stderr),
                    compiler_sha256=row['compiler_sha256'],environment=dict(PATH='')))
    assert len(graphs)==6 and len(object_paths)==len(set(object_paths))==14
    assert len(compiles)==len({row['stdout']['path'] for row in compiles})==28
    assert len({row['gate_input']['path'] for row in graphs})==6
    assert [len(row['object_paths'])*2 for row in graphs]==[2,2,6,2,4,12]
    return dict(graphs=graphs,compiles=compiles,total_fresh_objects=14,
        total_subject_object_compiles=28,original_native_gate_calls_with_subject_inputs=6,
        independent_ram_reference_compiles=10,independent_paging_reference_compiles=6,
        reference_object_compiles=16,reference_gate_calls=5,final_graph_compiles=12,
        source_of_counts='six explicit complete report graphs and all twenty-eight distinct empty-PATH stdout/stderr pairs reread',
        excludes_producer_bootstraps_and_native_gate_own_compilation=True,
        subject_library_loads=0,subject_entry_calls=0)

def build(output,*,core_compiler,disjoint_compiler_dir,views_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=static_report(SCHEMA,output);write_json(output/'report.json',result)
    try:
        binding=source_binding();inputs=snapshot_sources(output)
        core=Path(core_compiler).resolve();directory=Path(disjoint_compiler_dir).resolve()
        views_directory=Path(views_compiler_dir).resolve()
        assert sha(core.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
        qualifications=dict(disjoint=disjoint.validate_compiler(directory),views=views.validate_compiler(views_directory))
        compilers=dict(core=identity(core),disjoint=identity(directory/'compiler-rebuilt-2'),
            views=identity(views_directory/'compiler-rebuilt-2'))
        tool_paths=dict(python=Path(sys.executable).resolve())
        for name in ('ld','nm','objdump'):
            executable=shutil.which(name);assert executable,name;tool_paths[name]=Path(executable).resolve()
        tools={name:identity(path) for name,path in tool_paths.items()}
        result.update(binding=binding,source_inputs=inputs,compilers=compilers,compiler_qualifications=qualifications,
            tools=tools,original_component_references={})
        write_json(output/'report.json',result)
        result['boot_layout']=boot_binding.build(output/'boot-layout',ROOT,binding['contract'],elf)
        write_json(output/'report.json',result)
        references=ram.build(output/'ram-reference',core_compiler=core,
            disjoint_compiler_dir=directory,views_compiler_dir=views_directory)
        ram.verify(references)
        path=output/'ram-reference'/'report.json';assert json.loads(path.read_bytes())==references
        result['original_component_references']['ram']=dict(report=identity(path),source_binding=references['binding'],
            complete_objects=dict(workspace_ram=references['caller'],e820=references['e820'],reservation=references['reservation']),
            subject_entry_calls=0,subject_library_loaded=False,
            preservation_basis='fresh complete original graphs with unchanged standalone verifiers')
        write_json(output/'report.json',result)
        references=paging.build(output/'paging-reference',core_compiler=core,disjoint_compiler_dir=directory)
        paging.verify(references)
        path=output/'paging-reference'/'report.json';assert json.loads(path.read_bytes())==references
        result['original_component_references']['paging']=dict(report=identity(path),source_binding=references['binding'],
            complete_objects=dict(initial_paging=references['caller'],domain_owner=references['owner']),
            subject_entry_calls=0,subject_library_loaded=False,
            preservation_basis='fresh complete original graphs with unchanged standalone verifiers')
        write_json(output/'report.json',result)
        reports,refs=reference_reports(result)
        objects=output/'objects';objects.mkdir();rows=[]
        for role in LINK_ORDER:
            row=compile_source(objects,Path(compilers[ROLE_COMPILERS[role]]['path']),role_source(role),
                name='workspace-mapping-'+role.replace('_','-'))
            inspect_object(row,role)
            if role!='caller':
                assert row['object_sha256']==refs[role]['object_sha256']
                assert Path(row['path']).read_bytes()==Path(refs[role]['path']).read_bytes()
            rows.append(row);result[role]=row;result['completed_object_compiles']=list(rows)
            write_json(output/'report.json',result)
        bind_graph(result,output,rows,LINK_ORDER,core)
        result.update(status='COMPILED',native_object_count=6,preserved_original_objects=5,new_caller_count=1,
            ordinary_export_count=11,preserved_original_exports=9,
            component_empty_PATH_compiles=12,reference_empty_PATH_compiles=16,total_subject_object_compiles=28,
            original_native_gate_calls_with_subject_inputs=6,
            reference_compile_breakdown=dict(ram=10,paging=6),
            reference_gate_breakdown=dict(ram=3,paging=2,combined=1))
        result['count_inventory']=count_inventory(result)
        result['output_files']=output_files(output);verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:
        result['output_files']=output_files(output);write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED' and result['binding']==source_binding()
    verify_sources(result);verify_environment(result,('core','disjoint','views'));verify_scope(result)
    assert Path(result['boot_layout']['output'])==Path(result['output'])/'boot-layout'
    boot_binding.verify(result['boot_layout'],ROOT,result['binding']['contract'],elf)
    reports,refs=reference_reports(result)
    for role,row in refs.items():
        assert result[role]['object_sha256']==row['object_sha256']
        assert Path(result[role]['path']).read_bytes()==Path(row['path']).read_bytes()
    assert (result['component_empty_PATH_compiles'],result['reference_empty_PATH_compiles'],
        result['total_subject_object_compiles'],result['original_native_gate_calls_with_subject_inputs'])==(12,16,28,6)
    assert result['reference_compile_breakdown']==dict(ram=10,paging=6)
    assert result['reference_gate_breakdown']==dict(ram=3,paging=2,combined=1)
    assert result['reference_empty_PATH_compiles']==reports['ram']['total_subject_object_compiles']+(
        reports['paging']['component_empty_PATH_compiles']+reports['paging']['reference_empty_PATH_compiles'])
    assert result['total_subject_object_compiles']==2*len(LINK_ORDER)+result['reference_empty_PATH_compiles']
    assert result['original_native_gate_calls_with_subject_inputs']==sum(
        r['original_native_gate_calls_with_subject_inputs'] for r in reports.values())+1
    verify_graph(result,[result[role] for role in LINK_ORDER],LINK_ORDER)
    assert (result['native_object_count'],result['preserved_original_objects'],result['new_caller_count'],
        result['ordinary_export_count'],result['preserved_original_exports'])==(6,5,1,11,9)
    assert result['count_inventory']==count_inventory(result)
    verify_outputs(result);return result

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--output')
    parser.add_argument('--core-compiler')
    parser.add_argument('--views-compiler-dir')
    parser.add_argument('--disjoint-compiler-dir')
    parser.add_argument('--verify-report')
    args=parser.parse_args()
    if args.verify_report:
        if any((args.output,args.core_compiler,args.views_compiler_dir,args.disjoint_compiler_dir)):
            parser.error('--verify-report cannot be combined with build arguments')
        result=verify(json.loads(Path(args.verify_report).read_bytes()))
    else:
        if not all((args.output,args.core_compiler,args.views_compiler_dir,args.disjoint_compiler_dir)):
            parser.error('build requires output, core compiler, views compiler and disjoint compiler')
        result=build(args.output,core_compiler=args.core_compiler,
            views_compiler_dir=args.views_compiler_dir,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(schema=result['schema'],status=result['status'],source_sha256=SOURCE_SHA256,
        objects=result['native_object_count'],preserved_original_objects=result['preserved_original_objects'],
        records=result['graph']['prelink']['records'],relocations=result['graph']['prelink']['relocations'],
        object_capacity=result['graph']['prelink']['object_capacity'],complete_exports=result['ordinary_export_count'],
        metadata_bytes=result['native_text_binding']['metadata']['bytes'],
        total_subject_object_compiles=result['total_subject_object_compiles'],
        original_native_gate_calls_with_subject_inputs=result['original_native_gate_calls_with_subject_inputs'],
        maximum_export=result['stack']['maximum_export'],required_stack_bytes=result['stack']['required_stack_bytes'],
        all_eleven_complete_export_graphs_analyzed=result['stack']['all_declared_complete_export_graphs_analyzed'],
        fixed_stack_bytes=65536,safety_factor=3,margin_bytes=4096,call_return_bytes=8,
        subject_library_loaded=False,subject_entry_calls=0,original_provider_entry_calls=0,
        physical_page_accesses=0,guest_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD'),sort_keys=True))

if __name__=='__main__':main()
