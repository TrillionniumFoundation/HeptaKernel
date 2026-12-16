#!/usr/bin/env python3
"""Independent read-only source review; does not import or execute authored HIA."""
import ast
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

ROOT=Path('/tmp/heptakernel-8180/shared-vm-seed-work')
EXPECTED={
 'tools/author_disk_init_shared_vm_seed.py':'67b004dd1b1f779663ead988133b0fc53b050927',
 'src/disk_init_shared_vm_seed.hepta':'55575752a972bad512dfb0aec52dc80260ca6d60',
 'compatibility/disk-init-shared-vm-seed-abi.json':'5c0196869bb4c6440c5cbe38f9187684728dcc77',
 'compatibility/disk-init-shared-vm-seed-static-proof.json':'e184c5422f2469f1588e5b727daa3b301e625b7f',
 'docs/disk-init-shared-vm-seed.md':'dfb83ca0e85e27fc184bb3581b7c5e51e447aaef',
}
def identity(raw):
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
             git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
raws={name:(ROOT/name).read_bytes() for name in EXPECTED}
for name,blob in EXPECTED.items():assert identity(raws[name])['git_blob']==blob,name
author=ast.parse(raws['tools/author_disk_init_shared_vm_seed.py'])
pins=next(ast.literal_eval(n.value) for n in author.body if isinstance(n,ast.Assign)
          and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id=='PINS')
assert len(pins)==11
for name,values in pins.items():
 raws[name]=(ROOT/name).read_bytes()
 assert identity(raws[name])==dict(zip(('bytes','sha256','git_blob'),values)),name
abi=json.loads(raws['compatibility/disk-init-shared-vm-seed-abi.json'])
proof=json.loads(raws['compatibility/disk-init-shared-vm-seed-static-proof.json'])
assert abi['dependencies']=={name:identity(raws[name]) for name in pins}
source=raws['src/disk_init_shared_vm_seed.hepta']
assert len(source)==54706 and identity(source)['sha256']==abi['source_sha256']==proof['source_sha256']
assert identity(raws['compatibility/disk-init-shared-vm-seed-abi.json'])['sha256']==proof['abi_sha256']
assert b'\r' not in source and b'\n\n' not in source and source.endswith(b'\n')
def bodies(raw):
 matches=list(re.finditer(rb'^fn (\w+)\([^\n]*\n.*?^end\n',raw,re.M|re.S))
 result={m[1].decode():m[0] for m in matches}
 assert len(matches)==len(result)
 return result
fns=bodies(source)
assert len(fns)==15
graph={name:re.findall(r'"function":"(\w+)"',body.decode()) for name,body in fns.items()}
assert all(callee in fns for targets in graph.values() for callee in targets)
assert graph==proof['complete_call_graph']
counts=dict(functions=len(fns),blocks=len(re.findall(rb'^block ',source,re.M)),
            statements=len(re.findall(rb'^  ',source,re.M)),internal_call_sites=sum(map(len,graph.values())),
            imports=len(re.findall(rb'^import ',source,re.M)),
            value_instructions=len(re.findall(rb'^  (?:\w+:\w+|_) = ',source,re.M)),
            buffer_load_sites=source.count(b'buffer.load('),buffer_store_sites=source.count(b'buffer.store('),
            typed_cfg_edges=2*len(re.findall(rb'^  branch ',source,re.M))+len(re.findall(rb'^  jump ',source,re.M)))
counts['terminators']=len(re.findall(rb'^  (?:ret\(|branch |jump )',source,re.M))
ops=Counter(m.decode() for m in re.findall(rb'^  (?:\w+:\w+|_) = ([\w.]+)\(',source,re.M))
for key,value in counts.items():assert abi['source_structure'][key]==proof['source_structure'][key]==value,(key,value)
assert abi['operators']==dict(sorted(ops.items()))
assert counts==dict(functions=15,blocks=85,statements=933,internal_call_sites=114,imports=0,
                   value_instructions=848,buffer_load_sites=21,buffer_store_sites=1,typed_cfg_edges=83,terminators=85)
assert abi['exports']==[dict(name='native_disk_init_shared_vm_seed',parameters=['readbuf','mutbuf','u64'],
 result='u32',effects=['read','write','trap'],effects_mask=14,result_type_id=3,
 parameters_type_ids=[6,7,1],machine_argument_words=5,view_contract=1)]
assert source.splitlines()[1]==b'exports(native_disk_init_shared_vm_seed)'

# Compare actual helpers to independently extracted complete predecessor bodies.
for name,row in abi['copied_functions'].items():
 original=bodies(raws[row['source']])[name]
 assert fns[name]==original
 assert identity(original)=={k:row[k] for k in ('bytes','sha256','git_blob')}
assert len(abi['copied_functions'])==10
for name,row in abi['read_capability_transports'].items():
 original=bodies(raws[row['source']])[row['original_name']]
 changed=fns[name].decode()
 restored=changed.replace('fn '+name+'(', 'fn '+row['original_name']+'(',1).replace(':mutbuf',':readbuf')
 if name!='seed_context_read':restored=restored.replace('"function":"seed_context_read"','"function":"ac_read"')
 assert restored.encode()==original
 assert identity(original)==row['original'] and identity(fns[name])==row['adapted']
assert len(abi['read_capability_transports'])==3
v1=bodies(raws['src/disk_init_anon_coordinator.hepta'])['ac_config'].decode()
v2=bodies(raws['src/disk_init_shared_vm_coordinator.hepta'])['ac_config'].decode()
changes={37:(3544385972359023432,3616443566396951368),42:(1,2),121:(0,752),126:(0,8736),
         131:(0,16928),136:(0,2048),141:(0,24576),146:(0,0x40008000),151:(0,0x40048000),156:(0,5184)}
for number,(old,new) in changes.items():
 original=f'  ac_config__v{number}:u64 = const() {{"value":{old}}}'
 changed=f'  ac_config__v{number}:u64 = const() {{"value":{new}}}'
 assert v2.count(changed)==1
 v2=v2.replace(changed,original,1)
suffix='  sc_configuration_extra:bool = call(context) {"function":"sc_config_extra"}\n  sc_configuration_complete:bool = bool.and(ac_config__v247,sc_configuration_extra)\n  ret(sc_configuration_complete)\n'
assert v2.count(suffix)==1 and v2.replace(suffix,'  ret(ac_config__v247)\n',1)==v1

# Directly inspect public CFG and the only transitive store path.
public=fns['native_disk_init_shared_vm_seed'].decode()
chunks=re.split(r'^block (\w+)\([^\n]*\)\n',public,flags=re.M)
blocks={chunks[i]:chunks[i+1] for i in range(1,len(chunks),2)}
assert list(blocks)==['start','configuration','empty','admit','header','layout','derive','commit',
                     'ELF_refusal','shape_refusal','configuration_refusal','nonempty_refusal',
                     'header_refusal','layout_refusal','ceiling_refusal']
chain=['start','configuration','empty','admit','header','layout','derive']
targets=['configuration','empty','admit','header','layout','derive','commit']
refusals=['shape_refusal','configuration_refusal','nonempty_refusal','ELF_refusal',
          'header_refusal','layout_refusal','ceiling_refusal']
for name,yes,no in zip(chain,targets,refusals):
 branch=re.findall(r'^  branch \w+ (\w+)\([^\n]*?\) (\w+)\([^\n]*?\)$',blocks[name],re.M)
 assert branch==[(yes,no)]
store_functions={name for name,body in fns.items() if b'buffer.store(' in body}
assert store_functions=={'elf_accounting_store64'}
assert {name for name,targets in graph.items() if 'elf_accounting_store64' in targets}=={'native_disk_init_shared_vm_seed'}
assert [name for name,body in blocks.items() if '"function":"elf_accounting_store64"' in body]==['commit']
assert blocks['commit'].count('"function":"elf_accounting_store64"')==15
assert 'branch ' not in blocks['commit'] and 'jump ' not in blocks['commit']
constants={name:int(value) for name,value in re.findall(r'  (\w+):\w+ = const\(\) \{"value":(\d+)\}',blocks['commit'])}
writes=re.findall(r' = call\(commit_owners,(\w+),(\w+)\) \{"function":"elf_accounting_store64"\}',blocks['commit'])
offsets=[constants[at] for at,value in writes]
assert offsets==[184,192,200,208,216,240,224,232,1168,1176,1184,1192,1200,8,0]
written=[at+i for at in offsets for i in range(8)]
assert len(written)==len(set(written))==120
assert set(written)==set(range(16))|set(range(184,248))|set(range(1168,1208))
assert constants[writes[-2][1]]==2 and constants[writes[-1][1]]==int.from_bytes(b'HKVMC002','little')
assert proof['word_writer']['destination_word_offsets']==offsets
for name in ['ELF_refusal','shape_refusal','configuration_refusal','nonempty_refusal','header_refusal','layout_refusal','ceiling_refusal']:
 assert not re.search(r'call\(|buffer.store\(',blocks[name])
assert not re.search(r'buffer.load\(|call\(',blocks['start'])
assert abi['zero_regions']==[dict(offset=256,bytes=3840,end=4096),dict(offset=8192,bytes=32768,end=40960)]
assert [0x40000000,0x40000000+4096,0x40004000,0x40004000+16384]==abi['success']['accepted_ranges']['accepted_values']
assert ((max(0x40000000+4096,0x40004000+16384)+4095)&~4095)==0x40008000
assert 0x40008000+262144==0x40048000

# Frozen source identifies the actual image transport; no live-pointer claim.
exec_source=raws['src/disk_init_exec_start.hepta'].decode()
pages=raws['src/disk_init_pages_start.hepta'].decode()
assembly=raws['arch/x86_64/disk_init_boot.S'].decode()
assert 'image_at:usize = const() {"value":1256}' in exec_source
assert 'size_at:usize = const() {"value":160}' in exec_source
assert 'prefix:readbuf = borrow.read_range(image,first,bytes)' in exec_source
assert 'file_size_at:usize = const() {"value":160}' in pages
assert 'envelope_at:usize = const() {"value":1216}' in pages
assert 'header_bytes:usize = const() {"value":40}' in pages
assert 'prefix:mutbuf = borrow.mut_range(envelope,first,envelope_bytes)' in pages
for line in ['.if pmm_work-system_context != 40960','.if paging_request-system_context != 53248',
             '.if user_memory_work-system_context != 53312','.if frame_bridge_context-system_context != 65600']:
 assert line in assembly
assert '    .fill 9,8,0\nanon_state: .fill 128,1,0\n' in assembly
for name,raw in raws.items():assert (ROOT/name).read_bytes()==raw
report=dict(schema='heptakernel.shared-vm-seed-independent-static-review.v1',status='PASS',
 blocking_findings=[],reviewed_components={name:identity(raws[name]) for name in EXPECTED},
 frozen_dependencies={name:identity(raws[name]) for name in pins},all16_files_reread=True,
 copied_helpers_byte_identical=10,read_capability_transports_reversed_byte_identical=3,
 v1_v2_full_config_relation_rechecked=True,changed_expected_config_literals=10,
 complete_source_call_graph_and_counts_rechecked=True,source_structure=counts,
 public_machine_argument_words=5,metadata_expected_only=dict(magic='HIALVW01',bytes=352,effects=14,parameters=[6,7,1],result=3),
 all_refusals_before_first_store=True,only_commit_has_writer_calls=True,writer_call_sites=15,
 distinct_output_bytes=120,destination_word_offsets=offsets,magic_written_last=True,
 all_65600_owner_bytes_preserved_on_ordinary_refusal=True,live_publication_and_books_not_created=True,
 same_complete_ELF_admission_and_fixed_layout_preserved=True,
 derived_ranges=[0x40000000,0x40001000,0x40004000,0x40008000],derived_heap_arena=[0x40008000,0x40048000],
 image_transport='startup+1256, actual runtime_state+160 prefix; pages uses startup+1216 header40 plus same actual size',
 caller_obligations=['complete resident stable ELF image','exclusive/disjoint owners65600',
  'authenticate numeric config base to actual allocation and fetched-image identity',
  'real v2 initializer/PMM/publication success remains a later independent requirement'],
 source_only=True,seed_success_is_initialization_success=False,task_or_MM_authority_established=False,
 reviewer_author_or_parser_imports=0,reviewer_HIA_source_evaluations=0,reviewer_compiler_linker_native_library_guest_calls=0,
 full_runtime_qualified=False,full_linux_acceptance='HOLD')
out=Path('/tmp/heptakernel-8180/shared-vm-seed-independent-review.json')
payload=(json.dumps(report,indent=2,sort_keys=True)+'\n').encode();out.write_bytes(payload);assert out.read_bytes()==payload
print(json.dumps(dict(path=str(out),**identity(payload),status='PASS',source_evaluations=0,native_calls=0)))
