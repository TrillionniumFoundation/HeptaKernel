import ast,copy,hashlib,json,sys,traceback,types
from pathlib import Path
q=json.loads(sys.stdin.buffer.read());D=Path(q['root']);R=Path(q['runtime_source']);T=D/'source';O=D/'output'
def ident(p):
 p=Path(p).resolve();b=p.read_bytes()
 return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),mode='100755' if p.stat().st_mode&0o111 else '100644')
def receipt(p):return {k:v for k,v in ident(p).items() if k in ('path','bytes','sha256')}
def save(p,v):
 with Path(p).open('x') as f:json.dump(v,f,indent=2,sort_keys=True);f.write('\n')
assert not D.exists();D.mkdir(mode=0o700);T.mkdir();O.mkdir()
save(D/'request.json',q)
result=dict(schema='heptakernel.native106-tls-entry-static-repair.v1',status='FAIL',base_commit=q['base_commit'],
 native_compilations=0,guest_executions=0,whole_runtime_verifiers_executed=0,actual_ELF_metadata_binders_executed=0,
 fixture_parser_and_metadata_binding_doubles=True,actual_retained_report_file_reader=True,
 full106_qualification_claimed=False,full_linux_acceptance='HOLD')
try:
 before={};trees={};newtrees={}
 for row in q['dependencies']:
  p=R/row['path'];x=ident(p);assert all(x[k]==row[k] for k in ('bytes','git_blob_sha1','mode')),row['path']
  before[row['path']]=x
 for row in q['changes']:
  p=T/row['path'];p.parent.mkdir(parents=True,exist_ok=True);p.write_text(row['content']);p.chmod(0o644)
  assert ident(p)['git_blob_sha1']==row['git_blob_sha1']
  old=R/row['path'];trees[row['path']]=ast.parse(old.read_text());newtrees[row['path']]=ast.parse(p.read_text())
  compile(newtrees[row['path']],str(p),'exec')
 funcs=lambda tr:{n.name:n for n in tr.body if isinstance(n,ast.FunctionDef)}
 dump=lambda n:ast.dump(n,include_attributes=False)
 frame='tests/test_disk_init_tls_frame_runtime_binding.py';get='tests/test_disk_init_tls_get_runtime_binding.py';retire='tests/test_disk_init_loader_alias_retire_refusal.py'
 unchanged={}
 for path,names in ((frame,('tls_frame_layer','predecessor_controls','physical_controls','inventory_controls','metadata_controls','raw_contract_controls')),(get,('tls_get_layer','predecessor_controls','inventory_controls','symbol_controls','physical_controls','raw_contract_controls'))):
  a,b=funcs(trees[path]),funcs(newtrees[path])
  for name in names:assert dump(a[name])==dump(b[name]),(path,name)
  unchanged[path]=list(names)
 # Original guarded105 proof assertions remain exactly the same subtree.
 for path,fun in ((frame,'run'),(get,'run'),(get,'validate_graph')):
  old,new=funcs(trees[path])[fun],funcs(newtrees[path])[fun]
  for node in ast.walk(old):
   if isinstance(node,ast.If) and ast.unparse(node.test) in ('nonblock','native_count == 105'):
    assert any(isinstance(x,ast.If) and dump(x)==dump(node) for x in ast.walk(new)),(path,fun,ast.unparse(node.test))
 # The retirement patch is exactly one explicit count mapping addition.
 old=(R/retire).read_text();new=(T/retire).read_text()
 assert new==old.replace('expected_calls={104:41,105:43}[selected_runtime.NATIVE_OBJECT_COUNT]','expected_calls={104:41,105:43,106:44}[selected_runtime.NATIVE_OBJECT_COUNT]')
 table={104:41,105:43,106:44}
 assignments=[n for n in ast.walk(newtrees[retire]) if isinstance(n,ast.Assign) and any(isinstance(x,ast.Name) and x.id=='expected_calls' for x in n.targets)]
 assert len(assignments)==1
 for n,calls in table.items():
  env={'selected_runtime':types.SimpleNamespace(NATIVE_OBJECT_COUNT=n)}
  assert eval(compile(ast.Expression(assignments[0].value),'<retire-table>','eval'),env)==calls
 for n in (103,107):
  try:eval(compile(ast.Expression(assignments[0].value),'<retire-table>','eval'),{'selected_runtime':types.SimpleNamespace(NATIVE_OBJECT_COUNT=n)})
  except KeyError:pass
  else:raise AssertionError('unrequested retire count admitted')
 # Execute the real new context helper with explicit metadata/parser doubles;
 # the original106 retained-report reader executes on real temporary JSON.
 fn=funcs(newtrees[frame]);prod=ast.parse((R/'tests/disk_init_fionbio_runtime_build_support.py').read_text())
 readfn=funcs(prod)['read_preserved_runtime']
 reader_ns={'Path':Path,'json':json,'sha':lambda b:hashlib.sha256(b).hexdigest(),'base':types.SimpleNamespace(SCHEMA='heptakernel.disk-init-nonblock-runtime-native-build.v1')}
 exec(compile(ast.Module(body=[readfn],type_ignores=[]),'<original106-read-preserved-runtime>','exec'),reader_ns)
 F='disk-init-stop-activation-paging-boot-observe-tls-get-nonblock-fionbio-v1';N='disk-init-stop-activation-paging-boot-observe-tls-get-nonblock-v1'
 NS='heptakernel.disk-init-fionbio-runtime-native-build.v1'
 PS='heptakernel.disk-init-fionbio-syscall-exit-stack-proof.v1'
 fixture=O/'fixture';(fixture/'native/nonblock-runtime').mkdir(parents=True)
 raw64=fixture/'fixture64';raw32=fixture/'fixture32';raw64.write_bytes(b'fixture64');raw32.write_bytes(b'fixture32')
 ip=fixture/'inventory.json';ip.write_text('{"explicit_fixture":true}\n')
 paths=[str(fixture/('object'+str(i))) for i in range(106)]
 digests=[hashlib.sha256(str(i).encode()).hexdigest() for i in range(106)]
 previous=dict(schema=reader_ns['base'].SCHEMA,status='COMPILED',linked_object_count=105,object_paths=paths[:105],object_sha256=digests[:105])
 previous_path=fixture/'native/nonblock-runtime/report.json';previous_path.write_text(json.dumps(previous,sort_keys=True)+'\n')
 current=dict(schema=NS,status='COMPILED',linked_object_count=106,object_paths=paths,object_sha256=digests,
  output=str(fixture/'native'),fionbio_predecessor_storage='sha256-bound-json-report',
  preserved_fionbio_runtime_report=receipt(previous_path))
 inventory=dict(kind=F,object_paths=paths,object_sha256=digests,fionbio=dict(status='COMPILED',native=dict(object_sha256=digests[105],contract=dict(records=[dict(effects=30)]))))
 strict105=dict(kind=N,object_paths=paths[:105],object_sha256=digests[:105])
 rows=[dict(path=p,object_sha256=h) for p,h in zip(paths,digests,strict=True)]
 metadata=dict(kind=F,native_object_count=106,sections={'.hia.uabi':dict(bytes=9376,members=[
  dict(object_index=i,offset=o,bytes=z) for i,o,z in ((75,0,6432),(103,6432,1312),(105,7744,1632))],
  complete_ordered_raw_concatenation=True,unknown_tail_rejected=True)})
 fbind=dict(explicit_fixture=True,object_index=105)
 userviews=dict(kind=F,native_object_count=106,owner_object_indices=[75,103,105],metadata_bytes=9376,
  metadata_offsets=[0,6432,7744],metadata_member_bytes=[6432,1312,1632],caller_count=3,record_counts=[20,4,5],
  caller_external_call_counts=[35,3,2],retained_NONBLOCK_prefix_object_count=105,explicit_three_caller_inventory=True)
 observed=dict(kind=F,native_object_count=106,retained_current_105_objects=True,all_106_raw_objects_reread=True,
  all_106_complete_original_texts_bound=True,fionbio_object=rows[105],fionbio_binding=fbind,
  metadata_inventory=metadata,userviews_binding=userviews,nonblock={'explicit_fixture':105})
 binding=dict(tls_frame_binding=observed,tls_get_binding=observed,fionbio_owner_native_text=rows[105],
  fionbio_binding=fbind,fionbio_complete_metadata_inventory=metadata,images=[dict(native=copy.deepcopy(rows)),dict(native=copy.deepcopy(rows))])
 stack=dict(schema=PS,status='PASS',native_regions=106,complete106_authenticated=True,
  original105_prefix_reused_without_count_relaxation=True,fionbio_complete_inventory_binding=dict(
   input=receipt(ip),complete_metadata=metadata,fionbio=fbind,original_nonblock_owner=observed['nonblock'],
   all106_objects_bound=True,all105_prefix_objects_preserved_in_order=True,full_section_tails_bound=True))
 built=dict(native=current,executable=dict(linked=receipt(raw64),image=receipt(raw32),
  fionbio_metadata_inventory=receipt(ip),executable_binding=binding),syscall_exit_stack_proof=stack)
 def environment(active,*,count=106,native_schema=NS):
  events=[]
  def read(original):
   events.append('retained105-file-reader')
   return reader_ns['read_preserved_runtime'](original)
  def inventory_for(cur):
   return dict(inventory,object_paths=cur['object_paths'],object_sha256=cur['object_sha256'])
  def bind(image,inv):
   events.append('full106-binder-double-'+str(image['bits']))
   assert inv==inventory
   return active['executable']['executable_binding']['tls_frame_binding']
  native=types.SimpleNamespace(SCHEMA=native_schema,metadata_inventory=inventory_for,read_preserved_runtime=read,
   base=types.SimpleNamespace(metadata_inventory=lambda old:copy.deepcopy(strict105)))
  runtime=types.SimpleNamespace(elf=lambda data:{'bits':{b'fixture64':64,b'fixture32':32}[data]})
  support=types.SimpleNamespace(FIONBIO_KIND=F,NONBLOCK_KIND=N,bind_inventory=bind)
  def reject(name,call,controls,stage):
   try:call()
   except (AssertionError,KeyError,FileNotFoundError):controls.append(dict(name=name,stage=stage))
   else:raise AssertionError('fixture mutation admitted: '+name)
  env=dict(Path=Path,copy=copy,owner=types.SimpleNamespace(identity=receipt),support=support,runtime=runtime,reject=reject)
  exec(compile(ast.Module(body=[fn['fionbio_context'],fn['fionbio_extension_controls']],type_ignores=[]),'<new106-tls-helpers>','exec'),env)
  return env,types.SimpleNamespace(NATIVE_OBJECT_COUNT=count,native=native),events
 env,selected,events=environment(built);ctx=env['fionbio_context'](built,selected)
 assert ctx['previous']==previous
 assert events==['full106-binder-double-64','full106-binder-double-32','retained105-file-reader']
 fixture_controls=[]
 env['fionbio_extension_controls'](ctx,fixture,fixture_controls)
 assert len(fixture_controls)==len({r['name'] for r in fixture_controls})==15
 # Corrupt complete106 fields consistently across alias-shared observations:
 # assertions must reject even if every duplicate record carries the same lie.
 mutations=[]
 def add(name,path,value):mutations.append((name,path,value))
 add('native-count',('native','linked_object_count'),105)
 add('native-schema',('native','schema'),reader_ns['base'].SCHEMA)
 add('native-status',('native','status'),'FAIL')
 add('native-object-list-short',('native','object_paths'),paths[:-1])
 add('image-identity',('executable','linked','sha256'),'0'*64)
 ob=('executable','executable_binding','tls_frame_binding')
 add('whole-kind',ob+('kind',),N);add('whole-count',ob+('native_object_count',),105)
 for field in ('retained_current_105_objects','all_106_raw_objects_reread','all_106_complete_original_texts_bound'):
  add(field,ob+(field,),False)
 md=ob+('metadata_inventory',)
 add('metadata-kind',md+('kind',),N);add('metadata-count',md+('native_object_count',),105)
 ua=md+('sections','.hia.uabi')
 add('metadata-bytes',ua+('bytes',),7744)
 add('metadata-third-owner',ua+('members',2,'object_index'),104)
 add('metadata-third-offset',ua+('members',2,'offset'),7743)
 add('metadata-third-size',ua+('members',2,'bytes'),1631)
 add('metadata-tail-unbound',ua+('unknown_tail_rejected',),False)
 uv=ob+('userviews_binding',)
 for field,value in (('kind',N),('native_object_count',105),('owner_object_indices',[75,103]),
  ('metadata_bytes',7744),('metadata_offsets',[0,6432]),('metadata_member_bytes',[6432,1312]),
  ('caller_count',2),('record_counts',[20,4,4]),('caller_external_call_counts',[35,3,3]),
  ('retained_NONBLOCK_prefix_object_count',104),('explicit_three_caller_inventory',False)):
  add('userviews-'+field,uv+(field,),value)
 add('image-count',('executable','executable_binding','images',0,'native'),rows[:-1])
 sp=('syscall_exit_stack_proof',)
 for field,value in (('schema','heptakernel.disk-init-nonblock-syscall-exit-stack-proof.v1'),
  ('status','FAIL'),('native_regions',105),('complete106_authenticated',False),
  ('original105_prefix_reused_without_count_relaxation',False)):
  add('stack-'+field,sp+(field,),value)
 for field in ('all106_objects_bound','all105_prefix_objects_preserved_in_order','full_section_tails_bound'):
  add('stack-'+field,sp+('fionbio_complete_inventory_binding',field),False)
 add('prefix-digest',('native','preserved_fionbio_runtime_report','sha256'),'0'*64)
 add('prefix-bytes',('native','preserved_fionbio_runtime_report','bytes'),1)
 add('prefix-storage',('native','fionbio_predecessor_storage'),'unbound')
 rejected=[]
 for name,path,value in mutations:
  changed=copy.deepcopy(built);target=changed
  for key in path[:-1]:target=target[key]
  target[path[-1]]=copy.deepcopy(value)
  e,s,_=environment(changed)
  try:e['fionbio_context'](changed,s)
  except (AssertionError,KeyError,FileNotFoundError):rejected.append(name)
  else:raise AssertionError('new complete106 fixture accepted '+name)
 for name,kw in (('selected-count',{'count':105}),('selected-native-schema',{'native_schema':reader_ns['base'].SCHEMA})):
  e,s,_=environment(built,**kw)
  try:e['fionbio_context'](built,s)
  except AssertionError:rejected.append(name)
  else:raise AssertionError(name)
 # Cross-check exact new transport lengths against unchanged production proof.
 checker=(R/'tools/check_disk_init_fionbio_syscall_exit_stack.py').read_text()
 assert "base+len(code)-s['tls_frame_call_return']==35" in checker
 assert checker.count('guard_bytes=14')>=2
 gettxt=(T/get).read_text();frametxt=(T/frame).read_text()
 assert "raw=original(d,35)" in gettxt and "raw[13:15]==bytes.fromhex('0f 84')" in gettxt
 assert "frame_dispatch_bytes_hex=35 if fionbio" in frametxt
 assert "guard_bytes=14" in gettxt and "wide=fionbio or (nonblock and mode=='legacy')" in gettxt
 assert "==258" in frametxt and "==202" in gettxt
 for name,x in before.items():assert ident(R/name)==x
 result.update(status='PASS',original_files_unchanged=True,original_files=before,
  changes=[{k:v for k,v in row.items() if k!='content'} for row in q['changes']],
  unchanged_original_function_ASTs=unchanged,original105_proof_branches_exact=True,
  original_retire_source_single_mapping_addition=True,retire_tables_passed=3,retire_unknown_counts_rejected=2,
  fixture_complete106_positive_passed=True,full_binding_before_prefix_order_verified=True,
  actual_original_prefix_reader_fixture_passed=True,fixture_negative_controls=rejected,
  fixture_negative_control_count=len(rejected),new_extension_control_fixture_count=len(fixture_controls),
  new_extension_controls=fixture_controls,actual_ELF_negative_controls_pending=True,
  expected_real_controls=dict(frame103_104_105=243,frame106=258,get104_105=171,get106=202),
  expected_actual_transport=dict(frame_dispatch_bytes=35,legacy_guard_bytes=14,owned_guard_bytes=14),
  python=ident(Path(sys.executable).resolve()))
except BaseException as e:
 result['error']=repr(e);result['traceback']=traceback.format_exc();raise
finally:
 save(O/'report.json',result)
 print(json.dumps({k:result.get(k) for k in ('status','error','fixture_negative_control_count','new_extension_control_fixture_count','actual_ELF_negative_controls_pending','expected_real_controls','expected_actual_transport')}),flush=True)
