#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict whole-object compilation of ordinary workspace retirement-stage data."""
from __future__ import annotations
import argparse,ast,hashlib,json,re,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import default_task_workspace_mapping_build_support as mapping
import disk_init_exec_start_build_support as foundation
from hia_link_views_support import abi_records
ram,paging,owner=mapping.ram,mapping.paging,mapping.owner
sha,identity,elf=foundation.sha,foundation.identity,foundation.elf
disjoint,views,stack,unified=foundation.disjoint,foundation.views,foundation.stack,foundation.unified
write_json=foundation.write_json
SOURCE=ROOT/'src/default_task_workspace_retirement.hepta'
ABI=ROOT/'compatibility/default-task-workspace-retirement-abi.json'
DOC=ROOT/'docs/native-default-task-workspace-retirement.md'
WORKFLOW=ROOT/'.github/workflows/native-default-task-workspace-retirement-compile.yml'
COMPILE_DOC=ROOT/'docs/native-default-task-workspace-retirement-compile.md'
SCHEMA='heptakernel.default-task-workspace-retirement-native.v1'
LINK_SCHEMA='heptakernel.default-task-workspace-retirement-static-link.v1'
SOURCE_SHA256='5b95fc8ff2612325bb38ef5326920eda65f053fe6c15287d0b398383aa8d0c1b'
ABI_SHA256='350e51cdf6c4ee1456181c3e8a0a18bbceaf32742bc3a183814c13eb32cfe7be'
CALLER_EXPORTS=('native_default_task_workspace_retirement_check','native_default_task_workspace_retirement_prepare','native_default_task_workspace_retirement_validate')
IMPORTS=('native_default_task_workspace_mapping_check',)
LINK_ORDER=('caller','workspace_mapping','workspace_ram','initial_paging','domain_owner','e820','reservation')
ROLE_EXPORTS=dict(caller=CALLER_EXPORTS,workspace_mapping=mapping.CALLER_EXPORTS,
    **{role:mapping.ROLE_EXPORTS[role] for role in mapping.LINK_ORDER if role!='caller'})
EXPORTS=tuple(name for role in LINK_ORDER for name in ROLE_EXPORTS[role])
ROLE_SOURCES=dict(caller=SOURCE,workspace_mapping=mapping.SOURCE,
    **{role:mapping.ROLE_SOURCES[role] for role in mapping.LINK_ORDER if role!='caller'})
ROLE_COMPILERS=dict(caller='disjoint',workspace_mapping='disjoint',
    **{role:mapping.ROLE_COMPILERS[role] for role in mapping.LINK_ORDER if role!='caller'})
ROLE_IMPORT_SITES=dict(caller=list(IMPORTS),workspace_mapping=list(mapping.ROLE_IMPORT_SITES['caller']),
    **{role:list(mapping.ROLE_IMPORT_SITES[role]) for role in mapping.LINK_ORDER if role!='caller'})
RECORDS=[
 [CALLER_EXPORTS[0],2,[6,7],1,14,4,0,1],
 [CALLER_EXPORTS[1],2,[6,7,7],1,14,6,0,1],
 [CALLER_EXPORTS[2],2,[6,6,7],1,14,6,0,1],
 [IMPORTS[0],1,[6,6,7],1,14,6,1,1]]
ROLE_RECORDS=dict(caller=RECORDS,workspace_mapping=mapping.RECORDS,
    **{role:mapping.ROLE_RECORDS[role] for role in mapping.LINK_ORDER if role!='caller'})
FALSE_SCOPE=('runtime_qualified','hardware_firmware_provenance_qualified',
    'exclusive_bootstrap_authority_qualified','physical_RAM_ownership_qualified',
    'exclusive_workspace_lease_qualified','mapping_activated','retirement_qualified',
    'old_vm_consumers_compatible','resident_fit_proved','full_image_four_stack_proofs_done',
    'subject_library_loaded','ordinary_data_admission_behavior_qualified',
    'hardware_guard_pages_qualified','both_actual_CR3_roots_bound',
    'task_current_authority_qualified','physical_zero_before_retain_qualified',
    'monotonic_phase_authority_qualified','actual_loader_alias_retirement_qualified')
ZERO_SCOPE=('component_entry_calls','original_provider_entry_calls','subject_entry_calls',
    'physical_page_accesses','physical_zero_completions','physical_publications','live_commits',
    'privileged_subject_operations','guest_executions','new_deliberate_faults',
    'new_protected_memory_probes','modified_machine_code_executions','syscall_completions',
    'actual_cr3_writes','actual_tlb_invalidations','actual_table_installs','workspace_leases',
    'hardware_retirement_completions','actual_protected_stage_transitions')
ORIGINAL_BUILDER_IDENTITIES=json.loads("{\"tests/default_task_workspace_memory_build_support.py\":{\"bytes\":67684,\"sha256\":\"43189778ac4d48cea7ac2e7cca4be2187935f3d3025d98b6510f13f8df1deea7\",\"git_blob_sha1\":\"f7825f24f78c49a2a6a1af2acde5904daab17159\"},\"tests/default_task_domain_paging_build_support.py\":{\"bytes\":38450,\"sha256\":\"d6c8b699a203cd2fe691c7cf9907c61345668faf07ba51f0194cfaed9ca0c72a\",\"git_blob_sha1\":\"5bc30c9157912879fdbdd2bfa6f383eca929f3c9\"},\"tests/default_task_domain_owner_build_support.py\":{\"bytes\":32633,\"sha256\":\"68c8ae64c8a7e9c3c37ce1adabc11b4406b594e0d32eb2ab75f6e99b0f8da2f2\",\"git_blob_sha1\":\"6de204b329815d1923d7d59b24c9e30c00dac158\"},\"tests/default_task_workspace_mapping_build_support.py\":{\"bytes\":75481,\"sha256\":\"f79b3be7b0249f20783edbf4b3a824a267256343f94e27bab1d540c8b95e6478\",\"git_blob_sha1\":\"0fdb7e3e7c2eb048c3c042de01cde6b32c34c8f0\"}}")
EXPECTED_LITERAL_LOANS=json.loads("[{\"function\":\"wr_mapping\",\"block\":\"invoke\",\"name\":\"mapping\",\"root\":\"packet\",\"type\":\"readbuf\",\"offset\":64,\"bytes\":271104,\"declared_owner_bytes\":320320,\"end\":271168},{\"function\":\"wr_mapping\",\"block\":\"invoke\",\"name\":\"original\",\"root\":\"packet\",\"type\":\"readbuf\",\"offset\":320,\"bytes\":221696,\"declared_owner_bytes\":320320,\"end\":222016},{\"function\":\"wr_snapshot_matches\",\"block\":\"start\",\"name\":\"saved\",\"root\":\"record\",\"type\":\"readbuf\",\"offset\":256,\"bytes\":320320,\"declared_owner_bytes\":369728,\"end\":320576},{\"function\":\"wr_materialize\",\"block\":\"start\",\"name\":\"snapshot\",\"root\":\"record\",\"type\":\"mutbuf\",\"offset\":256,\"bytes\":320320,\"declared_owner_bytes\":369728,\"end\":320576}]")
EXPECTED_INPUT_HEADER=json.loads("[{\"offset\":0,\"name\":\"magic\",\"value\":\"3544425623663692616\"},{\"offset\":8,\"name\":\"version\",\"value\":1},{\"offset\":16,\"name\":\"input_bytes\",\"value\":320320},{\"offset\":24,\"name\":\"task0_phase\",\"allowed\":[0,1,2]},{\"offset\":32,\"name\":\"task1_phase\",\"allowed\":[0,1,2]},{\"offset\":40,\"name\":\"table_bytes\",\"value\":24576},{\"offset\":48,\"name\":\"task_count\",\"value\":2},{\"offset\":56,\"name\":\"reserved\",\"value\":0}]")
EXPECTED_RECORD_HEADER=json.loads("[{\"offset\":0,\"name\":\"magic\",\"value\":\"3544425619368725320\"},{\"offset\":8,\"name\":\"version\",\"value\":1},{\"offset\":16,\"name\":\"record_bytes\",\"value\":369728},{\"offset\":24,\"name\":\"input_bytes\",\"value\":320320},{\"offset\":32,\"name\":\"snapshot_offset\",\"value\":256},{\"offset\":40,\"name\":\"snapshot_bytes\",\"value\":320320},{\"offset\":48,\"name\":\"table_region_offset\",\"value\":320576},{\"offset\":56,\"name\":\"table0_offset\",\"value\":320576},{\"offset\":64,\"name\":\"table1_offset\",\"value\":345152},{\"offset\":72,\"name\":\"table_bytes\",\"value\":24576},{\"offset\":80,\"name\":\"table_words\",\"value\":3072},{\"offset\":88,\"name\":\"task_count\",\"value\":2},{\"offset\":96,\"name\":\"source_phase\",\"value\":1},{\"offset\":104,\"name\":\"target_phase\",\"value\":2},{\"offset\":112,\"name\":\"workspace_first\",\"value\":6422528},{\"offset\":120,\"name\":\"workspace_limit\",\"value\":7471104},{\"offset\":128,\"name\":\"workspace_bytes\",\"value\":1048576},{\"offset\":136,\"name\":\"workspace_first_word\",\"value\":1568},{\"offset\":144,\"name\":\"workspace_leaf_count\",\"value\":256},{\"offset\":152,\"name\":\"loader_first_word\",\"value\":1552},{\"offset\":160,\"name\":\"loader_leaf_count\",\"value\":5},{\"offset\":168,\"name\":\"lower_guard_word\",\"value\":1567},{\"offset\":176,\"name\":\"upper_guard_word\",\"value\":1824},{\"offset\":184,\"name\":\"mapping_record_bytes\",\"value\":271104},{\"offset\":192,\"name\":\"actual_cr3_writes\",\"value\":0},{\"offset\":200,\"name\":\"actual_tlb_flushes\",\"value\":0},{\"offset\":208,\"name\":\"actual_elf_fills\",\"value\":0},{\"offset\":216,\"name\":\"actual_loader_retirements\",\"value\":0},{\"offset\":224,\"name\":\"actual_mapping_installs\",\"value\":0},{\"offset\":232,\"name\":\"active_workspace_leases\",\"value\":0},{\"offset\":240,\"name\":\"commit_authority\",\"value\":0},{\"offset\":248,\"name\":\"reserved\",\"value\":0}]")


def composition(roles):
    roles=tuple(roles);assert roles==LINK_ORDER,roles
    exports=tuple(name for role in roles for name in ROLE_EXPORTS[role])
    assert len(roles)==7 and len(exports)==len(set(exports))==14
    assert sum(len(ROLE_RECORDS[role]) for role in roles)==20
    assert sum(len(ROLE_IMPORT_SITES[role]) for role in roles)==7
    assert sum(32+320*len(ROLE_RECORDS[role]) for role in roles)==6624
    return dict(roles=roles,exports=exports,objects=7,records=20,relocations=7,export_count=14,metadata_bytes=6624)

def source_paths():
    c=json.loads(ABI.read_bytes())
    preserved=[c['unchanged_old_contracts'][name]['path']
        for name in ('boot_source','linker','old_user_paging','old_retirement','old_zero','old_publisher','old_VM')]
    paths={SOURCE,ABI,DOC,WORKFLOW,COMPILE_DOC,Path(__file__).resolve(),
        *(ROOT/name for name in preserved),*mapping.source_paths(),ROOT/c['unchanged_old_contracts']['old_full_table_observer']['path'],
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
    """Bind the four exact source loans; this is not native execution."""
    bodies=[(name.decode(),function_bytes(raw,name.decode()))
        for name in re.findall(rb'(?m)^fn (\w+)\(',raw)]
    found=[]
    expected={(row['function'],row['block'],row['name']):row for row in EXPECTED_LITERAL_LOANS}
    assert len(expected)==len(EXPECTED_LITERAL_LOANS)==4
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
    assert len(re.findall(rb'=\s*borrow\.\w+\(',raw))==raw.count(b'loan.end(')==len(found)==4
    return found

def builder_derivation_binding():
    """Keep the original gate, ELF, whole-text and aggregate-stack algorithms."""
    prior=Path(mapping.__file__).read_bytes();current=Path(__file__).read_bytes()
    exact=["function_bytes","python_function_bytes","bytes_identity","source_row","role_source","inspect_object","text_bindings","snapshot_sources","verify_sources","output_files","verify_outputs","verify_environment","static_report","verify_scope","verify_compiles","bind_graph","verify_graph"]
    result=[]
    for name in exact:
        before=python_function_bytes(prior,name);after=python_function_bytes(current,name)
        assert after==before,name
        result.append(dict(function=name,original=bytes_identity(before),current=bytes_identity(after),exact_complete_body=True))
    transforms=json.loads("{\"compile_source\":[[\"name='default-task-workspace-mapping'\",\"name='default-task-workspace-retirement'\"]],\"admit_and_link_static\":[[\"the complete six-object subject graph uses this static-only link; no CDLL is constructed\",\"the complete seven-object subject graph uses this static-only link; no CDLL is constructed\"]],\"measure_stack\":[[\"heptakernel.default-task-workspace-mapping-stack.v1\",\"heptakernel.default-task-workspace-retirement-stack.v1\"]]}")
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
            changes=changes,complete_forward_and_inverse_equal=True))
    return dict(original_builder=identity(Path(mapping.__file__)),exact_functions=result,adapted_functions=adapted,
        gate_algorithm_unchanged=True,whole_text_and_metadata_algorithm_unchanged=True,
        all_export_aggregate_stack_algorithm_unchanged=True)

def source_binding():
    raw=SOURCE.read_bytes();abi=ABI.read_bytes();c=json.loads(abi)
    assert sha(raw)==SOURCE_SHA256 and sha(abi)==ABI_SHA256
    assert c['schema']=='heptakernel.default-task-workspace-retirement-abi.v1'
    assert c['source']==str(SOURCE.relative_to(ROOT)) and c['source_bytes']==len(raw)==31363
    assert c['source_sha256']==SOURCE_SHA256 and c['source_git_blob_sha1']==bytes_identity(raw)['git_blob_sha1']
    assert c['profile']=='hepta.hia.program.disjoint.v1'
    assert tuple(c['exports'])==CALLER_EXPORTS
    wanted_exports=[
        (['input:readbuf','ramwork:mutbuf'],[320320,24576],4),
        (['input:readbuf','record:mutbuf','ramwork:mutbuf'],[320320,369728,24576],6),
        (['input:readbuf','record:readbuf','ramwork:mutbuf'],[320320,369728,24576],6)]
    for name,(arguments,sizes,words) in zip(CALLER_EXPORTS,wanted_exports,strict=True):
        row=c['exports'][name]
        assert (row['arguments'],row['root_bytes'],row['register_words'])==(arguments,sizes,words)
        assert row['result']=='u64' and row['effects']==['read','write','trap']
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(CALLER_EXPORTS).encode()+b')\n')
    assert re.findall(rb'(?m)^import (\w+)\(',raw)==[name.encode() for name in IMPORTS]
    assert [raw.count(b'{"function":"'+name.encode()+b'"}') for name in IMPORTS]==[1]
    assert all(bytes_identity((ROOT/name).read_bytes())==row for name,row in ORIGINAL_BUILDER_IDENTITIES.items())
    assert Path(mapping.__file__).resolve()==ROOT/'tests/default_task_workspace_mapping_build_support.py'
    assert Path(ram.__file__).resolve()==ROOT/'tests/default_task_workspace_memory_build_support.py'
    assert Path(paging.__file__).resolve()==ROOT/'tests/default_task_domain_paging_build_support.py'
    assert Path(owner.__file__).resolve()==ROOT/'tests/default_task_domain_owner_build_support.py'
    assert mapping.foundation is ram.foundation is paging.foundation is owner.foundation is foundation
    builder_derivation=builder_derivation_binding()
    original_mapping=mapping.source_binding()
    assert original_mapping['source']==identity(mapping.SOURCE)
    assert original_mapping['original_ram_source_binding']['source']==identity(ram.SOURCE)
    assert original_mapping['original_paging_source_binding']['source']==identity(paging.SOURCE)
    assert original_mapping['original_paging_source_binding']['original_owner_source_binding']['source']==identity(owner.SOURCE)
    assert (mapping.SOURCE_SHA256,mapping.ABI_SHA256)==(
        '26f81c9e464e4739b05dd2f599c7661cd70247e55a2f865e6fde39bee3e4b476',
        'a300835f578b07d574458bee5e8ae952a80792fc08fe3639b40f22f928bfbf9d')
    assert c['planned_graph']==dict(objects=7,caller_exports=3,caller_imports=1,caller_records=4,
        caller_external_call_sites=1,records=20,relocations=7,total_exports=14,preserved_provider_exports=11,
        metadata_bytes=6624,
        records_by_role={role:len(ROLE_RECORDS[role]) for role in LINK_ORDER},
        relocations_by_role={role:len(ROLE_IMPORT_SITES[role]) for role in LINK_ORDER},
        metadata_by_role={role:32+320*len(ROLE_RECORDS[role]) for role in LINK_ORDER},
        native_gate_capacity=24,all_complete_provider_exports_retained=True,privileged_imports=0,measured=False)
    assert len(c['imports'])==1
    imported=c['imports'][0]
    assert imported['symbol']==IMPORTS[0]
    assert (imported['arguments'],imported['root_bytes'],imported['result'],imported['effects'],imported['static_call_sites'])==(
        ['readbuf','readbuf','mutbuf'],[221696,271104,24576],'u64',['read','write','trap'],['wr_mapping'])
    assert imported['maximum_direct_calls_per_public_entry']==1
    assert imported['complete_original_provider_graph_required'] is imported['read_only_mapping_record_and_embedded_input_may_alias'] is True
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
    assert tuple(dependencies)==LINK_ORDER[1:]
    assert imported['source']==dependencies['workspace_mapping']['source']
    assert imported['abi']==dependencies['workspace_mapping']['abi']
    def layout(rows,size):
        cursor=0
        for row in rows:
            assert row['offset']==cursor and row['bytes']>0
            cursor+=row['bytes']
        assert cursor==size
    layout(c['input']['regions'],320320);layout(c['record']['regions'],369728)
    assert [(row['offset'],row['bytes']) for row in c['input']['regions']]==[
        (0,64),(64,271104),(271168,24576),(295744,24576)]
    assert [(row['offset'],row['bytes']) for row in c['record']['regions']]==[
        (0,256),(256,320320),(320576,24576),(345152,24576)]
    assert c['input']['bytes']==320320 and c['record']['bytes']==369728
    assert c['input']['phase_header']==dict(bytes=64,magic_ascii='HKDWST01',words=EXPECTED_INPUT_HEADER)
    assert c['record']['header_words']==EXPECTED_RECORD_HEADER
    assert c['input']['original_mapping_input_borrow']==[320,221696]
    assert c['input']['original_mapping_record_borrow']==[64,271104]
    overlap=c['input']['intentional_readonly_overlap']
    assert overlap==dict(parent='input',children=[[64,271104],[320,221696]],both_children_readonly=True,
        complete_snapshot_is_exact_embedded_original_input=True,mutable_root_overlap_permitted=False)
    assert c['input']['initial_image_table_offsets']==[106944,197312]
    assert c['input']['canonical_mapping_table_offsets']==[222016,246592]
    assert c['input']['current_table_offsets']==[271168,295744]
    assert c['input']['original_initial_image_bytes_each']==24704
    assert c['input']['original_128_byte_receipts_retained_in_complete_snapshot'] is True
    assert c['input']['original_input_snapshot_authenticates_current_boot'] is False
    phases=c['phases']
    assert [phases[str(index)]['name'] for index in range(3)]==[
        'INITIAL_LOADING','RETIRED_UNMAPPED','RETIRED_MAPPED']
    assert phases['prepare_and_validate_require_phase_pair']==[1,1]
    assert phases['proposal_target_phase_pair']==[2,2]
    assert phases['independent_task_phase_pair_check_allowed'] is True
    assert phases['phase_is_supplied_record_data_not_monotonic_protected_state'] is phases['phase_rollback_prevention_external'] is True
    assert phases['anonymous_parent_must_remain_initially_absent'] is True
    assert phases['live_anonymous_address_space_validation'] is False
    relation=c['table_relation']
    assert (relation['table_bytes'],relation['words_per_task'],relation['complete_input_words_per_public_check'],
        relation['complete_candidate_words'])==(24576,3072,6144,6144)
    assert relation['loader_flat_words']==list(range(1552,1557))
    assert relation['loader_low_pt_words']==list(range(16,21))
    assert relation['loader_virtual_first']==0x610000 and relation['loader_bytes']==20480
    assert relation['loader_domain_roles']==[0,2,3,4,5]
    assert relation['workspace_flat_range']==[1568,1824] and relation['workspace_low_pt_range']==[32,288]
    assert (relation['workspace_first'],relation['workspace_limit'],relation['workspace_bytes'])==(0x620000,0x720000,1048576)
    assert relation['workspace_pte_flags_u64']=='9223372036854775811'
    assert (relation['lower_guard_flat_word'],relation['upper_guard_flat_word'])==(1567,1824)
    assert relation['guard_expected_zero_in_every_phase'] is relation['all_absent_entries_exact_zero'] is True
    assert (relation['allowed_present_parent_bits'],relation['allowed_present_leaf_bits'],relation['absent_ignored_bits'])==(32,96,0)
    assert (relation['initial_present_words_each'],relation['retired_unmapped_present_words_each'],
        relation['retired_mapped_present_words_each'])==(531,526,782)
    assert relation['unchanged_nonworkspace_words_per_task']==3072-256==2816
    assert relation['source_nonworkspace_hardware_bits_preserved_in_candidate'] is True
    assert relation['candidate_workspace_bits_are_exact_canonical_without_ad'] is True
    assert relation['validate_candidate_masks_any_bits'] is False
    assert relation['check_phase2_allows_only_original_present_leaf_ad_bits'] is True
    assert relation['whole_input_snapshot_retains_original_ad_bytes'] is relation['changed_ad_input_invalidates_prior_record_snapshot'] is True
    assert c['record']['record_is_not_HKLDR001'] is c['record']['no_READY_or_commit_bit'] is True
    assert c['record']['zero_authority_words']==list(range(24,32))
    assert all(int(EXPECTED_RECORD_HEADER[index]['value'])==0 for index in range(24,32))
    assert c['record']['output_buffer_numeric_cr3_binding_not_proven'] is True
    assert c['record']['candidate_tables_are_not_automatically_rebased_to_output_buffer'] is True
    bodies=c['derivation']['all_functions'];names=re.findall(rb'(?m)^fn (\w+)\(',raw)
    assert len(bodies)==len(names)==len(set(names))==30
    assert [row['function'].encode() for row in bodies]==names
    all_functions=[]
    for row in bodies:
        body=function_bytes(raw,row['function'])
        assert body.endswith(b'\nend') and len(body)==row['bytes'] and sha(body)==row['sha256']
        all_functions.append(dict(row,git_blob_sha1=bytes_identity(body)['git_blob_sha1']))
    assert c['derivation']['normalization']=='Whole fn through end trimEnd, no other normalization.'
    renames=dict(wp_word='wr_word',wp_put='wr_put',wp_clear='wr_clear',
        wp_copy='wr_copy',wp_equal='wr_equal',retire_leaf='wr_leaf')
    derived=[]
    for row in c['derivation']['exact_renamed_helpers']:
        source=(ROOT/row['source']).read_bytes();prior=row['source_identity']
        assert bytes_identity(source)==dict(bytes=prior['bytes'],sha256=prior['sha256'],git_blob_sha1=prior['git_blob'])
        before=function_bytes(source,row['original_function']);after=function_bytes(raw,row['function'])
        assert dict(bytes=len(before),sha256=sha(before))==row['original_identity']
        assert dict(bytes=len(after),sha256=sha(after))==row['derived_identity']
        assert renames[row['original_function']]==row['function']
        expected=before.replace(b'fn '+row['original_function'].encode()+b'(',b'fn '+row['function'].encode()+b'(',1)
        reverse=after.replace(b'fn '+row['function'].encode()+b'(',b'fn '+row['original_function'].encode()+b'(',1)
        for old,new in renames.items():
            expected=expected.replace(b'{"function":"'+old.encode()+b'"}',b'{"function":"'+new.encode()+b'"}')
            reverse=reverse.replace(b'{"function":"'+new.encode()+b'"}',b'{"function":"'+old.encode()+b'"}')
        assert after==expected and before==reverse,row['function']
        derived.append(dict(function=row['function'],original_function=row['original_function'],
            original_identity=bytes_identity(before),derived_identity=bytes_identity(after),complete_forward_and_inverse_equal=True))
    assert len(derived)==6 and {row['original_function'] for row in derived}==set(renames)
    adapted=[]
    for row in c['derivation']['explicitly_adapted_helpers']:
        source=(ROOT/row['source']).read_bytes();prior=row['source_identity']
        assert bytes_identity(source)==dict(bytes=prior['bytes'],sha256=prior['sha256'],git_blob_sha1=prior['git_blob'])
        before=function_bytes(source,row['original_function']);after=function_bytes(raw,row['function'])
        assert dict(bytes=len(before),sha256=sha(before))==row['original_identity']
        assert dict(bytes=len(after),sha256=sha(after))==row['derived_identity']
        expected=before
        for old,new in row['exact_replacements']:
            assert old.encode() in expected
            expected=expected.replace(old.encode(),new.encode())
        reverse=after
        for old,new in reversed(row['exact_replacements']):
            assert new.encode() in reverse
            reverse=reverse.replace(new.encode(),old.encode())
        assert after==expected and reverse==before,row['function']
        adapted.append(dict(function=row['function'],original_function=row['original_function'],
            exact_replacements=row['exact_replacements'],original_identity=bytes_identity(before),
            derived_identity=bytes_identity(after),complete_forward_and_inverse_equal=True))
    assert [(row['original_function'],row['function']) for row in adapted]==[
        ('wp_shape','wr_shape'),('wp_snapshot_matches','wr_snapshot_matches')]
    new_functions=c['derivation']['new_functions']
    assert len(new_functions)==22 and all(row in bodies for row in new_functions)
    assert {row['function'] for row in bodies}==(
        {row['function'] for row in derived}|{row['function'] for row in adapted}|{row['function'] for row in new_functions})
    assert len({row['function'] for row in derived}|{row['function'] for row in adapted})==8
    mask=c['derivation']['extracted_mask_sequence']
    old_retirement=(ROOT/c['unchanged_old_contracts']['old_retirement']['path']).read_bytes()
    old_tables=function_bytes(old_retirement,'retire_tables')
    original_function=mask['original_function_identity']
    assert bytes_identity(old_tables)==dict(bytes=original_function['bytes'],sha256=original_function['sha256'],
        git_blob_sha1=original_function['git_blob'])
    before_mask='\n'.join(line for line in old_tables.decode().splitlines()
        if re.match(r'  retire_tables__v(?:8|9|1[0-7]):',line))
    after_mask='\n'.join(line for line in function_bytes(raw,'wr_masked_equal').decode().splitlines()
        if re.match(r'  \w+:\w+ = ',line))
    assert before_mask==mask['original_sequence'] and after_mask==mask['derived_sequence']
    for text,field in ((before_mask,'original_sequence_identity'),(after_mask,'derived_sequence_identity')):
        row=mask[field]
        assert bytes_identity(text.encode())==dict(bytes=row['bytes'],sha256=row['sha256'],git_blob_sha1=row['git_blob'])
    replacements=mask['exact_symbol_replacements']
    token=re.compile(r'\b(?:'+'|'.join(re.escape(name) for name in replacements)+r')\b')
    assert token.sub(lambda match:replacements[match[0]],before_mask)==after_mask
    inverse={new:old for old,new in replacements.items()};assert len(inverse)==len(replacements)
    token=re.compile(r'\b(?:'+'|'.join(re.escape(name) for name in inverse)+r')\b')
    assert token.sub(lambda match:inverse[match[0]],after_mask)==before_mask
    assert len(before_mask.splitlines())==len(after_mask.splitlines())==mask['original_sequence_instructions']==10
    loans=literal_loan_inventory(raw)
    public_calls=[
        ['wr_shape_state','wr_input_header','wr_mapping','wr_table0','wr_table1'],
        ['wr_shape','wr_input_header','wr_mapping','wr_table0','wr_table1','wr_unmapped','wr_prepare_finish'],
        ['wr_shape','wr_input_header','wr_mapping','wr_table0','wr_table1','wr_unmapped','wr_validate_finish']]
    for entry,expected,root_count in zip(CALLER_EXPORTS,public_calls,(2,3,3),strict=True):
        body=function_bytes(raw,entry)
        assert re.findall(rb'{"function":"(\w+)"}',body)==[name.encode() for name in expected]
        assert body.count(b'buffer.len(')==root_count
        assert b'buffer.get' not in body and b'buffer.set' not in body and b'borrow.' not in body
    for name in ('wr_input_header','wr_mapping','wr_table0','wr_table1','wr_unmapped','wr_prepare_finish','wr_validate_finish'):
        body=function_bytes(raw,name)
        assert b'  ready:bool = compare.eq(status,zero)\n  branch ready ' in body
        assert body.endswith(b'block refused(prior:u64)\n  ret(prior)\nend')
    provider_body=function_bytes(raw,'wr_mapping')
    assert re.findall(rb'{"function":"(\w+)"}',provider_body)==[IMPORTS[0].encode()]
    assert b'  result:u64 = call(original,mapping,work) ' in provider_body
    assert b'  _ = loan.end(original)\n  _ = loan.end(mapping)\n  ret(result)' in provider_body
    assert re.findall(rb'{"function":"(\w+)"}',function_bytes(raw,'wr_validate_finish'))==[
        b'wr_record_header',b'wr_snapshot_matches',b'wr_record_tables']
    assert re.findall(rb'{"function":"(\w+)"}',function_bytes(raw,'wr_materialize'))==[
        b'wr_clear',b'wr_copy',b'wr_candidate_fill',b'wr_candidate_fill',b'wr_header_body',b'wr_put']
    materialize=function_bytes(raw,'wr_materialize')
    assert b'  published:u64 = call(record,zero,magic) {"function":"wr_put"}\n  ok:u64 = const() {"value":0}\n  ret(ok)' in materialize
    assert b'{"value":3544425619368725320}' in materialize
    for name in ('wr_table_match','wr_candidate_fill','wr_candidate_match'):
        assert b'{"value":3072}' in function_bytes(raw,name)
    table_match=function_bytes(raw,'wr_table_match')
    assert re.findall(rb'{"function":"(\w+)"}',table_match)==[
        b'wr_word',b'wr_expected',b'wr_word',b'wr_masked_equal']
    assert b'  base:u64 = select(mapped,mapped_base,initial_base)' in table_match
    expected_word=function_bytes(raw,'wr_expected')
    assert b'{"value":1552}' in expected_word and b'{"value":1557}' in expected_word
    assert b'compare.ne(phase,zero)' in expected_word and b'bool.and(loader,retired)' in expected_word
    candidate=function_bytes(raw,'wr_candidate_expected')
    assert b'{"value":1568}' in candidate and b'{"value":1824}' in candidate
    assert b'compare.ge(index,low)' in candidate and b'compare.lt(index,high)' in candidate
    assert b'  base:u64 = select(workspace,mapped,current)' in candidate
    assert re.findall(rb'{"function":"(\w+)"}',candidate)==[b'wr_word']
    candidate_match=function_bytes(raw,'wr_candidate_match')
    assert b'compare.eq(actual,expected)' in candidate_match and b'wr_masked_equal' not in candidate_match
    word_body=function_bytes(raw,'wr_header_word')
    values=re.findall(rb'  value(\d+):u64 = const\(\) {"value":(\d+)}',word_body)
    assert [(int(index),int(value)) for index,value in values]==[
        (index,int(row['value'])) for index,row in enumerate(EXPECTED_RECORD_HEADER)]
    assert b'{"value":32}' in function_bytes(raw,'wr_record_header')
    assert b'{"value":320320}' in function_bytes(raw,'wr_snapshot_matches')
    order=c['order'];mutation=c['mutation']
    assert order['external_calls_after_first_proposal_write']==0
    assert order['all_normal_refusals_before_first_proposal_write'] is True
    assert order['source_byte_store_order_is_not_atomic_or_release_publication'] is True
    assert mutation['input_preserved'] is mutation['validate_record_preserved'] is True
    assert mutation['prepare_record_preserved_on_all_normal_refusals'] is True
    assert mutation['prepare_success_writes_entire_private_record'] is True
    assert mutation['ramwork_bytes']==24576 and mutation['ramwork_may_change_on_provider_or_later_refusals'] is True
    assert mutation['actual_ramwork_bytes_must_be_retained_by_future_host_runner'] is True
    assert mutation['all_declared_lengths_require_complete_legitimate_backing'] is mutation['no_physical_address_dereference'] is True
    assert [c['returns'][name] for name in ('success','EINVAL_u64','EIO_u64','EAGAIN_u64','EOPNOTSUPP_u64')]==[
        '0','18446744073709551594','18446744073709551611','18446744073709551605','18446744073709551521']
    assert c['returns']['nonstandard_provider_status_execution_not_claimed'] is True
    lifetime=c['workspace_lifetime']
    assert lifetime['capacity_bytes']==1048576
    assert [(row['offset'],row['bytes']) for row in lifetime['payload_roots']]==[
        (0,320320),(320320,369728),(690048,24576)]
    assert lifetime['payload_end']==lifetime['prepare_or_validate_payload_bytes']==320320+369728+24576==714624
    assert lifetime['payload_capacity_remaining']==1048576-714624==333952
    assert lifetime['retirement_check_payload_bytes']==320320+24576==344896
    assert lifetime['guard_bytes_per_side']==64
    assert lifetime['total_with_three_guard_pairs']==714624+3*2*64==715008
    rounded=[((size+128+4095)//4096)*4096 for size in (320320,369728,24576)]
    assert lifetime['page_rounded_guarded_root_bytes']==rounded==[323584,372736,28672]
    assert lifetime['page_rounded_guarded_total']==sum(rounded)==724992
    assert lifetime['page_rounded_guarded_pages']==sum(rounded)//4096==177
    assert lifetime['page_rounded_guarded_remaining_bytes']==1048576-sum(rounded)==323584
    assert lifetime['page_rounded_guarded_remaining_pages']==256-177==79
    for name in ('no_live_root_is_reused_or_overlapped','ordinary_memory_lifetime_arithmetic_only',
        'does_not_make_unmapped_workspace_usable','separate_valid_bootstrap_staging_allocation_required_until_real_mapping',
        'actual_resident_or_physical_allocation_fit_unproved','original_four_stacks_outside_this_workspace_unchanged'):
        assert lifetime[name] is True
    assert lifetime['disk_snapshot_bytes_reclaimed']==0
    assert lifetime['retire_install_lease_retire_release_runtime_protocol_implemented'] is False
    preserved={};old=c['unchanged_old_contracts']
    for name in ('boot_source','linker','old_user_paging','old_retirement','old_zero','old_publisher','old_VM','old_full_table_observer'):
        item=old[name];raw_old=(ROOT/item['path']).read_bytes()
        assert bytes_identity(raw_old)==dict(bytes=item['bytes'],sha256=item['sha256'],git_blob_sha1=item['git_blob'])
        preserved[item['path']]=identity(ROOT/item['path'])
    observer=old['old_full_table_observer'];observer_raw=(ROOT/observer['path']).read_bytes()
    assert observer['functions']==['page_tables','observe_paging','observe_loader_alias_retire']
    observer_bodies={}
    for name in observer['functions']:
        body=python_function_bytes(observer_raw,name)
        assert dict(bytes=len(body),sha256=sha(body))==observer['function_identities'][name]
        observer_bodies[name]=bytes_identity(body)
    assert old['storage_alignment_directives']==110 and old['layout_assertions']==21
    assert old['four_stack_bytes']==dict(boot=65536,fault=16384,syscall=262144,irq=262144)
    assert old['disk_snapshot']['first']==0x800000 and old['disk_snapshot']['bytes']==4194304
    assert old['disk_snapshot']['reservation']==[0x7ff000,0xc01000] and old['disk_snapshot']['space_reclaimed_here']==0
    assert old['no_existing_source_modified'] is True and old['resident_end_limit']==0x5df000
    assert old['old_privileged_retirement_not_directly_compatible_with_new_domain_tables'] is True
    assert old['old_retirement_and_old_full_table_observer_are_not_modified_or_bypassed'] is True
    assert old['old_initial_and_retired_checker_reject_workspace_phase2'] is True
    assert old['new_phase2_is_explicit_separate_ordinary_data_relation'] is True
    q=c['qualification']
    assert q['text_audit']['errors']==[]
    assert q['text_audit']['counts']==dict(functions=30,blocks=162,instructions=444,calls=60,branches=64,
        loans=4,loan_ends=4,max_function_words=6,max_block_words=6,max_call_words=6)
    assert q['text_audit_is_not_compiler_or_execution'] is True
    assert q['stack_policy']==dict(bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
        entry_call_bytes=8,formula='3*(8+C)+4096 <=65536 for every complete exported graph')
    assert q['four_full_image_stack_bytes']==dict(boot=65536,fault=16384,syscall=262144,irq=262144)
    for name in ('new_compiler_executions','new_native_gate_entries','new_subject_calls','new_provider_calls',
        'actual_cr3_operations','actual_tlb_operations','actual_physical_page_accesses','actual_elf_fills',
        'actual_loader_retirements','guest_executions'):
        assert q[name]==0
    for name in ('host_qualified','standalone_stack_measured','full_image_stack_measured','actual_installation_qualified',
        'actual_task_identity_qualified','actual_boot_authority_qualified','actual_workspace_lease_qualified',
        'actual_retirement_or_release_qualified','runtime_qualified'):
        assert q[name] is False
    assert q['full_linux_acceptance']=='HOLD'
    return dict(source=identity(SOURCE),abi=identity(ABI),doc=identity(DOC),contract=c,
        original_mapping_source_binding=original_mapping,
        exact_original_builder_identities=ORIGINAL_BUILDER_IDENTITIES,builder_derivation=builder_derivation,
        exact_derived_functions=derived,explicit_adapted_functions=adapted,
        all_function_identities=all_functions,new_function_identities=new_functions,literal_loans=loans,
        original_mask_instructions=10,complete_mask_sequence_forward_and_inverse_equal=True,
        original_mask_sequence=bytes_identity(before_mask.encode()),derived_mask_sequence=bytes_identity(after_mask.encode()),
        complete_snapshot_bytes=320320,complete_record_bytes=369728,
        complete_original_provider_sources_preserved=True,whole_reference_object_comparison_required=True,
        current_native_hashes_not_fabricated=True,original_sources=preserved,old_observer_complete_functions=observer_bodies,
        unchanged_old_boot_storage_alignment_directives=110,unchanged_old_layout_assertions=21,
        all_6144_source_and_output_table_words_bound=True,all_five_loader_aliases_absent_in_candidates=True,
        both_guard_words_zero_in_every_phase=True,old_4MiB_disk_snapshot_unchanged=True,
        supplied_phase_is_not_physical_retirement=True,readonly_overlap_is_not_boot_authentication=True,
        ordinary_lifetime_payload_bytes=714624,ordinary_guarded_page_rounded_bytes=724992,
        old_privileged_retirement_incompatible_and_unchanged=True,
        planned_counts=dict(subject_object_compiles=42,original_gate_calls=7,
            reference_object_compiles=28,final_graph_object_compiles=14,
            objects=7,records=20,relocations=7,exports=14,metadata_bytes=6624),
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

def compile_source(output,compiler,source,*,name='default-task-workspace-retirement'):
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
    the complete seven-object subject graph uses this static-only link; no CDLL is constructed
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
    result=dict(schema='heptakernel.default-task-workspace-retirement-stack.v1',status='FAIL',library=before,exports={},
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
    stored=result['original_component_references'];assert set(stored)=={'mapping'}
    row=stored['mapping'];path=output/'mapping-reference'/'report.json'
    assert Path(row['report']['path'])==path and identity(path)==row['report']
    report=mapping.verify(json.loads(path.read_bytes()))
    assert report['output']==str(path.parent)
    assert report['compilers']==result['compilers']
    assert report['tools']==result['tools']
    assert report['compiler_qualifications']==result['compiler_qualifications']
    assert row['source_binding']==report['binding']
    assert row['subject_library_loaded'] is report['subject_library_loaded'] is False
    assert row['subject_entry_calls']==report['subject_entry_calls']==0
    assert row['preservation_basis']=='fresh complete original graphs with unchanged standalone verifiers'
    assert (report['total_subject_object_compiles'],report['original_native_gate_calls_with_subject_inputs'])==(28,6)
    references=dict(workspace_mapping=report['caller'],
        **{role:report[role] for role in mapping.LINK_ORDER if role!='caller'})
    assert set(references)==set(LINK_ORDER)-{'caller'}
    assert row['complete_objects']==references
    for role,reference in references.items():
        assert Path(reference['path']).is_relative_to(output/'mapping-reference')
        assert reference['source_sha256']==sha(role_source(role))
        inspect_object(reference,role)
    return dict(mapping=report),references

def count_inventory(result):
    """Reread all seven graph receipts and all forty-two distinct compile pairs."""
    output=Path(result['output']).resolve()
    stored=result['original_component_references'];assert set(stored)=={'mapping'}
    mapping_report=json.loads(Path(stored['mapping']['report']['path']).read_bytes())
    component={name:json.loads(Path(row['report']['path']).read_bytes())
        for name,row in mapping_report['original_component_references'].items()}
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
        ('mapping-reference',mapping_report,list(mapping.LINK_ORDER),(6,16,6),mapping.EXPORTS),
        ('combined',result,list(LINK_ORDER),(7,20,7),EXPORTS)]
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
    assert len(graphs)==7 and len(object_paths)==len(set(object_paths))==21
    assert len(compiles)==len({row['stdout']['path'] for row in compiles})==42
    assert len({row['gate_input']['path'] for row in graphs})==7
    assert [len(row['object_paths'])*2 for row in graphs]==[2,2,6,2,4,12,14]
    return dict(graphs=graphs,compiles=compiles,total_fresh_objects=21,
        total_subject_object_compiles=42,original_native_gate_calls_with_subject_inputs=7,
        independent_mapping_reference_compiles=28,
        reference_object_compiles=28,reference_gate_calls=6,final_graph_compiles=14,
        source_of_counts='seven explicit complete report graphs and all forty-two distinct empty-PATH stdout/stderr pairs reread',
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
        references=mapping.build(output/'mapping-reference',core_compiler=core,
            disjoint_compiler_dir=directory,views_compiler_dir=views_directory)
        mapping.verify(references)
        path=output/'mapping-reference'/'report.json';assert json.loads(path.read_bytes())==references
        result['original_component_references']['mapping']=dict(report=identity(path),source_binding=references['binding'],
            complete_objects=dict(workspace_mapping=references['caller'],
                **{role:references[role] for role in mapping.LINK_ORDER if role!='caller'}),
            subject_entry_calls=0,subject_library_loaded=False,
            preservation_basis='fresh complete original graphs with unchanged standalone verifiers')
        write_json(output/'report.json',result)
        reports,refs=reference_reports(result)
        objects=output/'objects';objects.mkdir();rows=[]
        for role in LINK_ORDER:
            row=compile_source(objects,Path(compilers[ROLE_COMPILERS[role]]['path']),role_source(role),
                name='workspace-retirement-'+role.replace('_','-'))
            inspect_object(row,role)
            if role!='caller':
                assert row['object_sha256']==refs[role]['object_sha256']
                assert Path(row['path']).read_bytes()==Path(refs[role]['path']).read_bytes()
            rows.append(row);result[role]=row;result['completed_object_compiles']=list(rows)
            write_json(output/'report.json',result)
        bind_graph(result,output,rows,LINK_ORDER,core)
        result.update(status='COMPILED',native_object_count=7,preserved_original_objects=6,new_caller_count=1,
            ordinary_export_count=14,preserved_original_exports=11,
            component_empty_PATH_compiles=14,reference_empty_PATH_compiles=28,total_subject_object_compiles=42,
            original_native_gate_calls_with_subject_inputs=7,
            reference_compile_breakdown=dict(mapping=28),
            reference_gate_breakdown=dict(mapping=6,combined=1))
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
    reports,refs=reference_reports(result)
    for role,row in refs.items():
        assert result[role]['object_sha256']==row['object_sha256']
        assert Path(result[role]['path']).read_bytes()==Path(row['path']).read_bytes()
    assert (result['component_empty_PATH_compiles'],result['reference_empty_PATH_compiles'],
        result['total_subject_object_compiles'],result['original_native_gate_calls_with_subject_inputs'])==(14,28,42,7)
    assert result['reference_compile_breakdown']==dict(mapping=28)
    assert result['reference_gate_breakdown']==dict(mapping=6,combined=1)
    assert result['reference_empty_PATH_compiles']==reports['mapping']['total_subject_object_compiles']
    assert result['total_subject_object_compiles']==2*len(LINK_ORDER)+result['reference_empty_PATH_compiles']
    assert result['original_native_gate_calls_with_subject_inputs']==sum(
        r['original_native_gate_calls_with_subject_inputs'] for r in reports.values())+1
    verify_graph(result,[result[role] for role in LINK_ORDER],LINK_ORDER)
    assert (result['native_object_count'],result['preserved_original_objects'],result['new_caller_count'],
        result['ordinary_export_count'],result['preserved_original_exports'])==(7,6,1,14,11)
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
        all_fourteen_complete_export_graphs_analyzed=result['stack']['all_declared_complete_export_graphs_analyzed'],
        fixed_stack_bytes=65536,safety_factor=3,margin_bytes=4096,call_return_bytes=8,
        subject_library_loaded=False,subject_entry_calls=0,original_provider_entry_calls=0,
        physical_page_accesses=0,guest_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD'),sort_keys=True))

if __name__=='__main__':main()
