#!/usr/bin/env python3
"""Read completed UCS-2 evidence without compiler, decoder, library or FFI calls."""
import hashlib,json,lzma,struct,sys
from pathlib import Path
from collections import Counter
ROOT=Path('/tmp/heptakernel-0095-review')
sys.path.insert(0,str(ROOT/'tests'))
import linux_ucs2_v1_independent_cases as model
BUILD=Path('/tmp/heptakernel-0095-ucs2-build-r1/report.json')
NATIVE=Path('/tmp/heptakernel-0095-ucs2-native-r1/report.json')
REPLAY=Path('/tmp/heptakernel-0095-ucs2-replay-r1/report.json')
DEST=ROOT/'validation/native-linux-ucs2-v1-20261230'
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
 p=Path(path).resolve();raw=p.read_bytes()
 return dict(path=str(p),bytes=len(raw),sha256=sha(raw))
def document(path):return json.loads(Path(path).read_bytes())
def bound(row):
 assert identity(row['path'])==row
 return Path(row['path'])
def text_section(path):
 raw=Path(path).read_bytes();head=struct.unpack_from('<16sHHIQQQIHHHHHH',raw)
 assert head[0][:7]==b'\x7fELF\x02\x01\x01' and head[1:4]==(3,62,1)
 sections=[struct.unpack_from('<IIQQQQIIQQ',raw,head[6]+64*i) for i in range(head[12])]
 names=sections[head[13]];table=raw[names[4]:names[4]+names[5]]
 chosen=[row for row in sections if table[row[0]:].split(b'\0',1)[0]==b'.text']
 assert len(chosen)==1
 row=chosen[0];return row[3],raw[row[4]:row[4]+row[5]]
def executable(path):
 raw=Path(path).read_bytes();_,code=text_section(path)
 return dict(file_bytes=len(raw),file_sha256=sha(raw),text_bytes=len(code),text_sha256=sha(code),seals=15)
def check_memory(obs,case,expected,side,alias,protected):
 geometry=obs['geometry'];allocations=geometry['allocations'];views=geometry['views']
 count=2 if case['export'] in (model.AS_UTF8,model.STRNCMP) else 1
 shared=alias and (side=='hia' or case['first_offset']%2==case['second_offset']%2)
 topology='shared_backend' if shared else 'aligned_disjoint_projection' if side=='c' and alias else 'disjoint'
 assert geometry['topology']==topology and len(views)==count
 assert len(allocations)==(1 if shared else count)
 before=[bytes.fromhex(raw) for raw in obs['before']];after=[bytes.fromhex(raw) for raw in obs['after']]
 assert len(before)==len(after)==len(allocations)
 spans=[]
 for index,allocation in enumerate(allocations):
  start,length=allocation['offset'],allocation['length']
  assert len(before[index])==len(after[index])==allocation['bytes']
  assert 64<=start<=start+length<=allocation['bytes']
  assert allocation['body_address']==allocation['base']+start
  assert before[index][:start]==after[index][:start] and before[index][start+length:]==after[index][start+length:]
  assert allocation['protected'] is protected and allocation['exact_root_end_prot_none'] is protected
  assert allocation['readonly_mapping'] is (protected and (index==0 or case['export']==model.STRNCMP))
  if protected:assert start+length==allocation['bytes'] and allocation['bytes']%4096==0
  span=(allocation['base'],allocation['base']+allocation['bytes'])
  assert all(span[1]<=other[0] or other[1]<=span[0] for other in spans)
  spans.append(span)
 for index,view in enumerate(views):
  role=('first','second')[index];selected=0 if shared else index
  allocation=allocations[selected];start,length=allocation['offset'],allocation['length']
  assert view['allocation']==selected and view['offset']==case[role+'_offset'] and view['length']==case[role+'_length']
  assert view['address']==allocation['body_address']+view['offset']
  assert before[selected][start:start+length].hex()==case[role+'_hex']
  assert after[selected][start:start+length].hex()==expected[role+'_after_hex']
  if side=='c' and (index==0 or case['export']==model.STRNCMP):assert view['address']%2==0
 assert obs['return']==obs['raw_return']&model.MASK64==expected['return_code']
 if side=='c' and case['export']==model.STRNCMP:assert obs['raw_return'] in (-1,0,1)
 else:assert obs['raw_return']==obs['return']
 pointers=[view['address'] for view in views];maximum=case.get('raw_maxlength',case.get('raw_count'))
 if case['export']==model.AS_UTF8:
  arguments=[pointers[1],pointers[0],maximum] if side=='c' else [pointers[0],views[0]['length'],maximum,pointers[1],views[1]['length']]
 elif case['export']==model.STRNCMP:
  arguments=[pointers[0],pointers[1],maximum] if side=='c' else [pointers[0],views[0]['length'],pointers[1],views[1]['length'],maximum]
 else:
  arguments=[pointers[0]]+([] if side=='c' else [views[0]['length']])
  if case['export'] in (model.STRNLEN,model.STRSIZE):arguments.append(maximum)
 assert arguments==obs['arguments']
 return spans
def transition(previous,obs,updates):
 old=[bytearray(raw) for raw in previous['after']];geometry=previous['geometry']
 for role,payload in updates.items():
  index=('first','second').index(role);view=geometry['views'][index]
  allocation=geometry['allocations'][view['allocation']];raw=bytes.fromhex(payload)
  assert view['offset']==0 and len(raw)==allocation['length']
  start=allocation['offset'];old[view['allocation']][start:start+len(raw)]=raw
 if obs is None:return dict(geometry=geometry,after=[bytes(raw) for raw in old])
 assert geometry==obs['geometry'] and [bytes(raw).hex() for raw in old]==obs['before']
 return dict(geometry=geometry,after=[bytes.fromhex(raw) for raw in obs['after']])
def event_pair(events,row,obs,side):
 entry=row['case']['export']
 if side=='c':entry=entry[len('native_linux_'):-len('_v1')]
 prefix=dict(index=row['index'],side=side,entry=entry,arguments=obs['arguments'],
  before_sha256=[sha(bytes.fromhex(raw)) for raw in obs['before']],executable=obs['executable_before'])
 assert json.loads(next(events))==dict(prefix,phase='attempt')
 assert json.loads(next(events))==dict(prefix,phase='return',raw_return=obs['raw_return'],
  return_code=obs['return'],after_sha256=[sha(bytes.fromhex(raw)) for raw in obs['after']])

build,native,replay=map(document,(BUILD,NATIVE,REPLAY))
assert build['status']=='COMPILED' and native['status']==replay['status']=='PASS'
assert build['hia_compiler_processes']==24 and build['native_gate_calls']==8 and len(build['builds'])==8
assert native['native_calls']==native['native_attempts']==native['native_returns']==5402
assert native['original_c_calls']==5108 and native['protected_native_calls']==34
assert replay['replayed_native_calls']==5402 and replay['replayed_original_c_calls']==5108
assert all(replay[key]==0 for key in ('new_native_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'))
for key in ('build_report','reference_report','ordinary_report','protected_report','protected_process'):bound(native[key])
assert native['build_report']==identity(BUILD) and replay['original_report']==identity(NATIVE)
build_details={key:document(bound(value)) for key,value in build['builds'].items()}
libraries={key:executable(bound(item['library'])) for key,item in build_details.items()}
assert len({item['file_sha256'] for item in libraries.values()})==8
stack_max=max(row['required_stack_bytes'] for item in build_details.values() for row in item['stack'].values())
assert stack_max<=65536
reference=document(bound(native['reference_report']))
reference_binding=executable(bound(reference['library']))
assert reference['status']=='BUILT' and reference['original_c_compilations']==2
counts=Counter();parts=[];mutants=[];domain=[];retained_groups=set();case_inventory={row['id']:row for row in model.extra_cases()}
for kind in ('ordinary','protected'):
 part_path=bound(native[kind+'_report']);part=document(part_path);protected=kind=='protected'
 assert part['status']=='PASS' and part['protected'] is protected
 assert part['build_report']==native['build_report'] and part['reference_report']==native['reference_report']
 for name,row in part['source_inputs'].items():
  assert identity(ROOT/name)==row
  assert (Path(part['output'])/'source-inputs'/name).read_bytes()==(ROOT/name).read_bytes()
 observed=Counter();retained={}
 with lzma.open(Path(part['output'])/'observations.jsonl.xz','rt') as journal,(Path(part['output'])/'events.jsonl').open() as events:
  for index,line in enumerate(journal):
   row=json.loads(line);case=row['case'];assert row['index']==index
   expected=model.expected(case);correct=row['variant']=='correct';hia_expected=expected if correct else row['wrong']
   assert row['hia']['executable_before']==row['hia']['executable_after']==libraries[row['library']]
   hia_spans=check_memory(row['hia'],case,hia_expected,'hia',row['alias'],protected)
   event_pair(events,row,row['hia'],'hia')
   observed['hia_calls']+=1;counts['hia_calls']+=1
   assert (row['c'] is not None)==bool(expected['original_entries'])
   if row['c'] is not None:
    assert row['c']['executable_before']==row['c']['executable_after']==reference_binding
    c_spans=check_memory(row['c'],case,expected,'c',row['alias'],protected)
    assert all(end<=other or other_end<=start for start,end in hia_spans for other,other_end in c_spans)
    event_pair(events,row,row['c'],'c');observed['original_c_calls']+=1;counts['original_c_calls']+=1
   if row['alias']:
    observed['hia_shared_alias_calls']+=1;counts['hia_shared_alias_calls']+=1
    topology='skipped_original_c' if row['c'] is None else row['c']['geometry']['topology']
    observed['alias/'+topology]+=1;counts['alias/'+topology]+=1
   if row['reuse'] is not None:
    group=row['reuse'];retained_groups.add(group)
    if group not in retained:
     assert not row['caller_updates'] and row['c'] is not None
     retained[group]={side:dict(geometry=row[side]['geometry'],after=[bytes.fromhex(raw) for raw in row[side]['after']]) for side in ('hia','c')}
    else:
     for side in ('hia','c'):
      retained[group][side]=transition(retained[group][side],row[side],row['caller_updates'])
    observed['persistent_calls']+=1;counts['persistent_calls']+=1
   if not correct:
    assert any(hia_expected[key]!=expected[key] for key in ('return_code','first_after_hex','second_after_hex'))
    assert row['c'] is not None
    mutants.append(dict(library=row['library'],entry=case['export'],hia_return=row['hia']['return'],
     correct_return=expected['return_code'],reference_return=row['c']['return'],
     output_differs=hia_expected['second_after_hex']!=expected['second_after_hex']))
   if row['group']=='independent-extra':
    assert case==case_inventory.pop(case['id'])
    domain.append(dict(id=case['id'],entry=case['export'],hia_return=row['hia']['return'],original_c_return=row['c']['return']))
    if case['export']==model.AS_UTF8:
     actual=bytes.fromhex(expected['second_after_hex']);start=case['second_offset'];length=row['hia']['return']
     assert length==194431 and actual[start+length]==0
     assert tuple(map(ord,actual[start:start+length].decode('utf-8','surrogatepass')))==tuple(range(1,65536))
  assert events.read()==''
 assert observed['hia_calls']==part['calls']==part['hia_attempts']==part['hia_returns']
 assert observed['original_c_calls']==part['c_attempts']==part['c_returns']
 parts.append(dict(kind=kind,source_inputs=len(part['source_inputs']),counts=dict(observed)))
assert counts['hia_calls']==5402 and counts['original_c_calls']==5108 and not case_inventory
assert counts['hia_shared_alias_calls']==237
assert counts['alias/shared_backend']==129 and counts['alias/aligned_disjoint_projection']==81
assert counts['alias/skipped_original_c']==27 and counts['persistent_calls']==16 and len(retained_groups)==2
assert len(mutants)==6 and {row['library'] for row in mutants}=={key for key in libraries if not key.endswith('-correct')}
process=document(bound(native['protected_process']))
assert process['exit']==0 and process['error'] is None and process['process_group_stopped'] is True
assert bound(process['stderr']).read_bytes()==b''
for item in build_details.values():
 for key in ('source','object','library','core','compiler','helper','decoder'):bound(item[key])
original=(ROOT/'tests/linux_reference/ucs2_v1_locked/lib/ucs2_string.c').read_bytes()
unit=bound(reference['source']).read_bytes()
assert len(reference['regions'])==6
for region in reference['regions']:
 piece=original[region['original_offset']:region['original_offset']+region['bytes']]
 assert sha(piece)==region['sha256'] and piece==unit[region['translation_unit_offset']:region['translation_unit_offset']+region['bytes']]
audit=replay['execution_audit'];assert audit['scope_completed'] is True and audit['active'] is False
assert audit['static_decoder_subprocess_attempts']==24 and audit['rejected_attempts']==0 and audit['rejected_events']==[]
assert audit['new_subject_compiler_processes']==audit['new_ctypes_library_loads']==audit['new_subject_entry_calls']==0
bound(audit['decoder']);bound(audit['decoder_source'])
journal=bound(replay['execution_audit_journal'])
assert identity(journal)==audit['event_log']
events=[json.loads(line) for line in journal.read_text().splitlines()]
assert events==audit['static_decoder_events'] and len(events)==24
decoded=Counter()
options=['-D','-z','-w','-b','binary','-m','i386:x86-64','-M','intel','--insn-width=16']
for event in events:
 assert event['event']=='subprocess.Popen' and event['allowed'] is True
 assert event['executable']==audit['decoder'] and event['cwd'] is None and event['environment'] is None
 assert len(event['matching_subjects'])==1
 key=event['matching_subjects'][0];decoded[key]+=1
 base,text=text_section(build_details[key]['library']['path'])
 assert (event['text_base'],event['text_bytes'],event['text_sha256'])==(base,len(text),sha(text))
 assert len(event['argv'])==13 and event['argv'][1:11]==options
 assert event['argv'][11]=='--adjust-vma='+str(base)
 assert identity(event['argv'][0])==audit['decoder']
assert set(decoded)==set(libraries) and set(decoded.values())=={3}
archive=identity(DEST/'raw-evidence.tar.xz')
assert archive['bytes']==4029256 and archive['sha256']=='b3feaceb1fe5e14b369cc8ef22b32e0595b7e8fec8aebff94e5500980cf90f1c'
receipt=dict(schema='heptakernel.ucs2-independent-native-readback.v1',status='PASS',
 reader=identity(__file__),archive=archive,build=identity(BUILD),native=identity(NATIVE),replay=identity(REPLAY),
 counts=dict(counts),parts=parts,all_domain_cases=domain,all_nonzero_u16_values=65535,
 all_domain_conversion_bytes=194431,complete_backing_allocations_and_guards_checked=True,
 abi_argument_words_checked=True,actual_shared_and_projected_pointer_geometry_checked=True,
 persistent_sequences=sorted(retained_groups),caller_updates_and_retained_complete_allocations_checked=True,
 protected_child_exit=process['exit'],protected_hia_calls=34,protected_original_c_calls=19,
 compiled_incorrect_variants=mutants,original_C_definitions_exactly_bound=6,
 hia_compiler_processes=24,native_prelink_gate_calls=8,maximum_variant_stack_bytes=stack_max,
 static_decoder_attempts=24,decoder_attempts_per_variant=dict(decoded),
 additional_subject_calls=0,additional_original_C_calls=0,additional_compiler_processes=0,
 additional_static_decoder_processes=0,additional_library_loads=0,additional_guests=0,
 full_linux_acceptance='HOLD',default_runtime_adopted=False)
target=DEST/'independent-readback.json'
assert not target.exists();target.write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
print(json.dumps(dict(status='PASS',receipt=str(target),counts=dict(counts),stack_max=stack_max),sort_keys=True))
