#!/usr/bin/env python3
"""Text/JSON/raw-byte binding only; does not import or execute a candidate."""
import hashlib,json,re,stat
from pathlib import Path
BASE=Path('/tmp/heptakernel-8180-thirteen-stack-binding')
S=BASE/'source';O=BASE/'actual-bound';O.mkdir(exist_ok=True)
I=Path('/tmp/heptakernel-8180-new99-inspector-recovery/original/run/inspection')
G=Path('/tmp/heptakernel-8180-vm-linked99-recovery/original-graph')
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
def emit(name,v):
 b=v if isinstance(v,bytes) else (json.dumps(v,indent=2)+'\n').encode();(O/name).write_bytes(b);return ident(b)
baseline=(S/'original-thirteen-driver.py.txt').read_bytes()
if ident(baseline)['git_blob']!='fce72e76fc68e31a61a9217339d3bd02cd4cd9d5' and ident(baseline[:-1])['git_blob']=='fce72e76fc68e31a61a9217339d3bd02cd4cd9d5':baseline=baseline[:-1]
assert ident(baseline)['git_blob']=='fce72e76fc68e31a61a9217339d3bd02cd4cd9d5'
r=json.loads((S/'partial-input-recipe.json').read_bytes());before=json.loads(json.dumps(r))
c=json.loads(Path('/tmp/heptakernel-8180-new99-inspector-recovery/independent-artifact-custody.json').read_bytes())
assert c['status']=='COMPLETE_ORIGINAL_ARTIFACT_AND_DECODED_TEXT_VERIFIED'
assert c['all_56_USTAR_files_bytes_modes_padding_checksum_verified'] and c['all_58_ZIP_files_full_bytes_CRC_and_modes_verified']
inspection={p.relative_to(I).as_posix():p for p in I.rglob('*') if p.is_file()}
assert set(inspection)==set(c['original_inspection_files']) and len(inspection)==8
for n,p in inspection.items():
 assert not p.is_symlink();raw=p.read_bytes();row=c['original_inspection_files'][n]
 assert ident(raw)=={k:row[k] for k in ('bytes','sha256','git_blob')} and stat.S_IMODE(p.stat().st_mode)==row['mode']
child=json.loads(inspection['report.json'].read_bytes());cid=ident(inspection['report.json'].read_bytes())
assert child['status']=='PASS' and child['command']['exit_code']==0 and child['command']['timeout_seconds']==60
assert child['command']['argv'][-1]==c['original_inspection_directory']+'/inputs/analysis.elf'
assert child['stdout']==ident(inspection['objdump.stdout'].read_bytes()) and child['stderr']==ident(b'')
v=r['literal_values'];v.update(INSPECTION_REPORT_SHA=cid['sha256'],INSPECTION_SCHEMA=child['schema'],INSPECTION_OBJECTS_FIELD='vm_account_objects',INSPECTOR_BLOB=child['observer']['git_blob'])
assert child['vm_account_objects']==v['NEW_OBJECT_IDS']
text=baseline.decode();patches=[]
for name,old in r['original_pending_assignment_lines'].items():
 value=v[name];assert value is not None
 literal=json.dumps(value,sort_keys=True,separators=(',',':')) if name.startswith('NEW_') else repr(value)
 new=name+' = '+literal;assert text.count(old+'\n')==1
 text=text.replace(old+'\n',new+'\n',1);patches.append(dict(name=name,before=old+'\n',after=new+'\n'))
doc='"""Analyze thirteen component stack roots in the qualified new99 image.\n\nOnly fifteen identity/schema assignments and this docstring differ from the\nreviewed fce72 template. The original Analyzer, policy, full twelve functions,\ninstruction decoder and analysis algorithm remain unchanged. Each requested\nroot must satisfy 3 * incoming + 4096 <= 65536. External caller, IRQ, fault,\nlive MM and runtime authority remain unqualified. No original tool is rerun.\n"""'
consumer=(S/'restore_vm_stat_account_thirteen_stack_inputs.py.in').read_text()
assert 'BOUND_DOCSTRING = '+repr(doc)+'\n' in consumer
a=text.index('"""');b=text.index('"""',a+3)+3;old_doc=text[a:b];text=text[:a]+doc+text[b:]
patches.append(dict(name='accurate_docstring',before=old_doc,after=doc));bound=text.encode()
inverse=text
for p in reversed(patches):
 assert inverse.count(p['after'])==1;inverse=inverse.replace(p['after'],p['before'],1)
assert inverse.encode()==baseline
assert bound.split(b'\ndef need(',1)[1]==baseline.split(b'\ndef need(',1)[1]
assert len(re.findall(r'^def ',text,re.M))==12
bid=emit('check_disk_init_vm_stat_account_thirteen_component_stack_bound.py.in',bound)
r['bound_stack_source']=bid;r['status']='ACTUAL_ORIGINAL_INPUT_IDENTITIES_BOUND'
raw_checks=[]
for row in r['required_input_roles']:
 if row['relative_to']=='LINK_DIRECTORY':
  p=G/row['path'];raw=p.read_bytes();assert not p.is_symlink() and stat.S_IMODE(p.stat().st_mode)==row['mode'];assert ident(raw)==row['identity']
 elif row['relative_to']=='EXACT_RECORDED_INSPECTION_DIRECTORY':
  p=inspection[row['path']];raw=p.read_bytes();assert stat.S_IMODE(p.stat().st_mode)==row['mode']
  if row['identity'] is not None:assert ident(raw)==row['identity']
  row['identity']=ident(raw)
 elif row['role']=='bound-stack-driver':raw=bound;row['identity']=bid
 else:
  p=BASE/'frozen'/row['identity']['git_blob'];raw=p.read_bytes();assert ident(raw)==row['identity']
 raw_checks.append(dict(role=row['role'],bytes=len(raw),identity=row['identity'],mode=row['mode']))
assert len(raw_checks)==172 and len({x['role'] for x in raw_checks})==172
r['input_payload_bytes']=sum(x['bytes'] for x in raw_checks)
r['known_rows_are_preserved_source_identities_not_new_execution_observations']=False
r['all_actual_graph_and_Inspector_copies_must_be_recovered_and_fully_rehashed_before_binding']=True
rid=emit('input-recipe.json',r)
relation=dict(schema='heptakernel.vm-stat-account-thirteen-stack-actual-literal-relation.v1',baseline=ident(baseline),candidate=bid,patches=patches,complete_forward_and_inverse_equal=True,unchanged_definitions=12,unchanged_tail_bytes=len(bound.split(b'\ndef need(',1)[1]),actual_candidate_execution=0)
relid=emit('source-relation.json',relation)
ob=dict(schema='heptakernel.vm-stat-account-thirteen-stack-actual-binding-observations.v1',candidate=bid,recipe=rid,relation=relid,original_custody=ident(Path('/tmp/heptakernel-8180-new99-inspector-recovery/independent-artifact-custody.json').read_bytes()),actual_original_inspection_report=cid,original_inspection_directory=c['original_inspection_directory'],complete172_input_bytes_rehashed=r['input_payload_bytes'],all_input_rows=raw_checks,actual_Analyzer=None,actual_restorer=None,actual_collector=None,original_graph_parent_conclusion='failure',full_job_log_independently_read=False)
oid=emit('binding-observations.json',ob)
print(json.dumps(dict(candidate=bid,recipe=rid,relation=relid,observations=oid,input_bytes=r['input_payload_bytes'])))
