from pathlib import Path
import json,hashlib,collections
root=Path('/tmp/heptakernel-a10c-coverage-atomic-llist-v1')
def pairs(rows):
 d={}
 for key,value in rows:
  if key in d:raise ValueError('duplicate JSON key '+key)
  d[key]=value
 return d
raw0=(root/'coverage-before.json').read_bytes();raw1=(root/'coverage-after.json').read_bytes()
b=json.loads(raw0,object_pairs_hook=pairs);a=json.loads(raw1,object_pairs_hook=pairs)
delta=json.loads((root/'delta.json').read_bytes(),object_pairs_hook=pairs)
ident=lambda raw:dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
assert ident(raw0)['git_sha1']=='05e1e528e867998cb3c3329c17f26bd3f3ca2fb7'
assert ident(raw1)['git_sha1']=='74c8085733b1aba9013fa3fedcc797b424c411b4'
assert b.keys()==a.keys()
assert all(a[k]==b[k] for k in b if k not in ('snapshot','gates','source_family_obligations','progress_checkpoints'))
assert b['full_rewrite_complete'] is a['full_rewrite_complete'] is False
assert b['inventory_complete'] is a['inventory_complete'] is False
assert a['snapshot']=='atomic-llist-component-progress-20261231'
assert len(a['gates'])==len(b['gates'])==17
assert a['x86_64_syscall_table']==b['x86_64_syscall_table'] and len(a['x86_64_syscall_table'])==422
appended=lambda old,items:old+[item for item in items if item not in old]
changed=[]
for i,(old,new) in enumerate(zip(b['gates'],a['gates'])):
 assert old['id']==new['id']
 if old['id']!='concurrency-ordering':assert old==new;continue
 assert old.keys()==new.keys()
 assert all(new[k]==old[k] for k in old if k not in ('implementation_paths','evidence','verified_subset'))
 assert new['implementation_paths']==appended(old['implementation_paths'],['src/linux_llist_v1.hepta','src/linux_atomic64_core_v1.hepta'])
 assert new['evidence']==appended(old['evidence'],delta['llist_evidence']+delta['atomic64_evidence'])
 assert new['verified_subset']==old['verified_subset']+delta['gate_addendum']
 changed.append(('gates',i))
assert len(changed)==1
affected={('lib','lib'):(['src/linux_llist_v1.hepta'],delta['llist_evidence']),('include','include/linux'):(['src/linux_llist_v1.hepta'],delta['llist_evidence']),('arch','arch/x86'):(['src/linux_atomic64_core_v1.hepta'],delta['atomic64_evidence'])}
assert b['source_family_obligations'].keys()==a['source_family_obligations'].keys()
seen=[]
for group,oldrows in b['source_family_obligations'].items():
 newrows=a['source_family_obligations'][group];assert len(oldrows)==len(newrows)
 for i,(old,new) in enumerate(zip(oldrows,newrows)):
  assert old['path']==new['path']
  key=(group,old['path'])
  if key not in affected:assert old==new;continue
  assert old.keys()==new.keys()
  assert all(new[k]==old[k] for k in old if k not in ('implementation_paths','evidence'))
  sources,evidence=affected[key]
  assert new['implementation_paths']==appended(old['implementation_paths'],sources)
  assert new['evidence']==appended(old['evidence'],evidence)
  assert old['status']==new['status']=='IN_PROGRESS'
  changed.append(('source_family_obligations',group,i));seen.append(key)
assert len(seen)==len(set(seen))==3 and set(seen)==set(affected)
assert len(b['progress_checkpoints'])==301
assert a['progress_checkpoints'][:301]==b['progress_checkpoints']
assert a['progress_checkpoints'][301:]==delta['checkpoints'] and len(a['progress_checkpoints'])==305
assert len({x['commit'] for x in delta['checkpoints']})==4
assert not ({x.get('commit') for x in b['progress_checkpoints']} & {x['commit'] for x in delta['checkpoints']})
def spans(text):
 decoder=json.JSONDecoder();result={}
 def white(i):
  while i<len(text) and text[i].isspace():i+=1
  return i
 def parse(i,path):
  i=white(i);start=i
  if text[i]=='{':
   i=white(i+1)
   while text[i]!='}':
    key,i=decoder.raw_decode(text,i);i=white(i);assert text[i]==':'
    i=white(parse(i+1,path+(key,)))
    if text[i]==',':i=white(i+1)
    else:assert text[i]=='}'
   i+=1
  elif text[i]=='[':
   i=white(i+1);j=0
   while text[i]!=']':
    i=white(parse(i,path+(j,)));j+=1
    if text[i]==',':i=white(i+1)
    else:assert text[i]==']'
   i+=1
  else:_,i=decoder.raw_decode(text,i)
  result[path]=(start,i);return i
 assert white(parse(0,()))==len(text)
 return result
text0=raw0.decode();text1=raw1.decode();s0=spans(text0);s1=spans(text1)
regions=[]
for path in [('snapshot',)]+changed:regions.append((s0[path][0],s0[path][1],s1[path][0],s1[path][1],list(path)))
regions.append((s0[('progress_checkpoints',300)][1],s0[('progress_checkpoints',300)][1],s1[('progress_checkpoints',300)][1],s1[('progress_checkpoints',304)][1],['progress_checkpoints','append-four']))
regions.sort();assert len(regions)==6
p0=p1=0
for begin0,end0,begin1,end1,path in regions:
 assert begin0>=p0 and begin1>=p1
 assert text0[p0:begin0].encode()==text1[p1:begin1].encode(),path
 p0,p1=end0,end1
assert text0[p0:].encode()==text1[p1:].encode()
for i in range(301):
 l0,r0=s0[('progress_checkpoints',i)];l1,r1=s1[('progress_checkpoints',i)]
 assert text0[l0:r0].encode()==text1[l1:r1].encode()
familyrows=[row for rows in a['source_family_obligations'].values() for row in rows];assert len(familyrows)==659
counter=lambda rows:dict(sorted(collections.Counter(row['status'] for row in rows).items()))
expected=json.loads((root/'report.json').read_bytes())
for key,rows in [('gate_statuses',a['gates']),('syscall_statuses',a['x86_64_syscall_table']),('source_family_statuses',familyrows)]:assert counter(rows)==expected[key]
last=[dict(commit=x.get('commit'),scope_prefix=x.get('scope','')[:180]) for x in b['progress_checkpoints'][-8:]]
print(json.dumps(dict(schema='heptakernel.atomic-llist-ledger-independent-review.v1',status='STRUCTURAL_PASS',before=ident(raw0),after=ident(raw1),source_families=659,syscalls=422,gates=17,gate_statuses=counter(a['gates']),syscall_statuses=counter(a['x86_64_syscall_table']),family_statuses=counter(familyrows),historical_checkpoints_preserved_structurally_and_bytewise=301,appended_checkpoints=4,all_bytes_outside_six_scoped_regions_identical=True,scoped_regions=[r[4] for r in regions],all_original_status_acceptance_fields_identical=True,full_rewrite_complete=False,inventory_complete=False,recent_historical_checkpoints=last,new_compiler_invocations=0,new_native_calls=0,new_guest_executions=0),sort_keys=True,indent=2))
