from pathlib import Path
import hashlib,json,struct,sys,time
base=Path('/home/qian-qi/heptakernel-284970-build')
root=base/'work98-runtime'
sys.path[:0]=[str(root/'tests'),str(root/'tools')]
import test_disk_init_tls_set_runtime as guest
import test_disk_init_tls_owner as lifecycle
import test_disk_init_tls_accept_user_snapshot as refresh
sha=lambda raw:hashlib.sha256(raw).hexdigest()
sources={}
for module in (guest,lifecycle,refresh):
 path=Path(module.__file__).resolve();raw=path.read_bytes()
 sources[str(path)]={'bytes':len(raw),'sha256':sha(raw)}
assert sources[str(Path(guest.__file__).resolve())]['sha256']=='6e221e7bd845c50099bab2621510a274b0594201cd6a0d6f16acfa210bf3ac47'
out=base/'tls98-guest-oracle-audit-01'
out.mkdir(exist_ok=False)
result={'schema':'heptakernel.tls-runtime-independent-owner-oracle-review.v1','status':'FAIL','sources':sources,'results':[],'native_subject_executions':0,'guest_executions':0,'runtime_qualified':False}
def save():
 (out/'report.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
save()
try:
 words=lifecycle.words
 for variant in ('a','b'):
  case=out/variant;case.mkdir()
  frozen=time.monotonic_ns()
  program=guest.user_program(case/'program',frozen,variant)
  files={}
  for name,length in (('alpha.bin',43),('beta.bin',71)):
   payload=bytes((i*29+length)&255 for i in range(length))
   path=case/name;path.write_bytes(payload)
   files['/vfs/'+name]={'payload_path':str(path),'size':len(payload),'sha256':sha(payload)}
  fixture={'program':program,'files':files}
  active_gs=0x12345000
  predicted=guest.prediction(fixture,active_gs)
  reference=bytearray(1024)
  current=[0,0,0x3b,0x3b];generation=0;completed=0;rejected=0
  transitions=[]
  binding=lambda:lifecycle.binding(generation,task=1,incarnation=1,cpu=0,epoch=1,gs=active_gs)
  for index,request in enumerate(program['plan']):
   action=request['tls_actions']
   for bit,field,selector in ((1,0,0x3b),(2,1,0x3b),(4,0,0),(8,1,0)):
    if action&bit:current[field]=0;current[field+2]=selector
   snap=words(*current)
   reference[80:112]=snap
   prior_owner=bytes(reference[272:592])
   if index==0:
    reference[:64]=binding()
    status,roots=lifecycle.prediction('initialize',[binding(),snap,prior_owner],(64,32,320))
   else:
    status,roots=refresh.prediction(refresh.REFRESH,[binding(),snap,prior_owner],(64,32,320))
    assert roots[2][:64]==prior_owner[:64] and roots[2][96:]==prior_owner[96:]
   assert status==0
   reference[272:592]=roots[2]
   option=request['rdi']&0xffffffff
   handled=request['nr']&0xffffffff==158 and option in (4097,4098)
   if handled:
    mat=lifecycle.material(request['rdi'],request['rsi'],current)
    reference[64:272]=mat
    plan_words=lifecycle.unpack(mat,26)[6:]
    planned_status=plan_words[3]
    if planned_status:
     assert planned_status==(1<<64)-1
     rejected+=1
     assert reference[272:592]==roots[2]
     reference[920:928]=words(planned_status)
    else:
     status,roots=lifecycle.prediction('begin',[binding(),mat,bytes(reference[272:592])],(64,208,320))
     assert status==0
     pending=roots[2]
     assert lifecycle.unpack(pending,40)[1]==1
     generation+=1
     reference[:64]=binding()
     evidence=lifecycle.evidence(binding(),mat)
     status,roots=lifecycle.prediction('complete',[evidence,mat,pending],(200,208,320))
     assert status==0
     reference[272:592]=roots[2]
     reference[592:720]=evidence[64:192]
     reference[720:920]=evidence
     reference[920:928]=words(0)
     current=list(plan_words[10:14]);completed+=1
   actual_prediction=predicted['calls'][index]
   assert sha(reference)==actual_prediction['tls_root_sha256'],(variant,index,request['label'])
   assert actual_prediction['after_tls']==current
   assert actual_prediction['tls_generation']==generation
   assert reference[928:]==bytes(96)
   transitions.append({'index':index,'label':request['label'],'generation':generation,'owner_sha256':sha(reference[272:592]),'full_tls_root_sha256':sha(reference),'cache':lifecycle.unpack(reference[336:368],4),'frozen_material_sha256':sha(reference[368:576])})
  assert predicted['root']==reference
  assert predicted['generation']==completed==predicted['successful_sets']
  assert predicted['invalid_sets']==rejected
  case_row={'variant':variant,'status':'PASS','program':{'path':program['path'],'sha256':program['sha256'],'code_bytes':program['code_bytes'],'code_file_bytes':program['code_file_bytes']},'compared_intermediate_roots':len(transitions),'root_bytes_each':1024,'successful_sets':completed,'invalid_sets':rejected,'delegated':predicted['delegated'],'generation':generation,'full_final_root_sha256':sha(reference),'transitions':transitions}
  result['results'].append(case_row);save()
 for path,row in sources.items():
  raw=Path(path).read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
 result.update(status='PASS',all_original_model_sources_reread_unchanged=True,
  complete_owner_cache_frozen_and_error_state_model_agreement=True,
  model_reference='independent previously native-tested owner lifecycle and fresh-snapshot byte models',
  source_or_oracle_modified=False,programs_assembled=2,model_states_compared=68)
 save()
 print(json.dumps({key:result[key] for key in ('status','programs_assembled','model_states_compared','native_subject_executions','guest_executions')},sort_keys=True))
except BaseException as e:
 result['error']=repr(e);save();raise
