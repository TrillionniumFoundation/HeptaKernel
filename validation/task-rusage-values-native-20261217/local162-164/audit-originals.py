#!/usr/bin/env python3
"""Passive audit of original 162/164 evidence. No project import or subprocess."""
import ast,collections,hashlib,io,json,os,stat,struct,sys,tarfile,time,traceback
from pathlib import Path,PurePosixPath
BASE=Path('/workspace/scratch/284970d60e09')
HERE=Path(__file__).resolve().parent
OUT=HERE/'attempt01'
BUILD=BASE/'local-rusage-build162'
HOST=BASE/'local-rusage-host164'
NATIVE=Path('/tmp/heptakernel-284970-rusage-build162/execution01/native')
OBS=HOST/'execution01/host'
ROOT=BASE/'task-rusage-native148/validation-root'
MASK=(1<<64)-1
INVALID=(1<<64)-22
OPS=('normalize','merge','snapshot')
EXPORTS={'normalize':'native_task_rusage_normalize_sample','merge':'native_task_rusage_merge','snapshot':'native_task_rusage_snapshot'}
SHAPES={'normalize':(96,88),'merge':(88,88,88),'snapshot':(88,144)}
READ={}
ACTIVITY=dict(project_imports=0,original_project_model_calls=0,original_project_verifier_calls=0,
 subprocesses=0,HIA_compiler_invocations=0,C_compiler_invocations=0,native_subject_entries=0,
 independent_saved_record_arithmetic_checks=0,current_critical_AST_parses=0)
def digest(raw):
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
def read(path):
 path=Path(path).resolve();raw=path.read_bytes();row=dict(path=str(path),**digest(raw))
 if str(path) in READ:assert READ[str(path)]==row,('changed during audit',str(path))
 READ[str(path)]=row
 return raw
def identity(path):
 path=Path(path).resolve();return dict(path=str(path),**digest(read(path)))
def check_id(row,path=None):
 p=Path(path or row['path']).resolve();actual=identity(p)
 assert all(actual[k]==row[k] for k in ('path','bytes','sha256')),('identity',str(p))
 if 'git_blob' in row:assert actual['git_blob']==row['git_blob']
 if 'mode' in row:assert oct(stat.S_IMODE(p.stat().st_mode))==row['mode']
 return actual
def no_dupes(pairs):
 answer={}
 for key,value in pairs:
  if key in answer:raise ValueError('Duplicate JSON key: '+key)
  answer[key]=value
 return answer
def decode(raw):
 def nonfinite(value):raise ValueError('Nonfinite JSON value: '+value)
 return json.loads(raw,object_pairs_hook=no_dupes,parse_constant=nonfinite)
def load(path):return decode(read(path))
def save(path,value):
 raw=(json.dumps(value,sort_keys=True,indent=2)+'\n').encode();path.parent.mkdir(parents=True,exist_ok=True)
 with path.open('xb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
 assert path.read_bytes()==raw
 return dict(path=str(path),**digest(raw))
def files(root):
 paths=sorted(root.rglob('*'));assert not any(p.is_symlink() for p in paths)
 return {str(p.relative_to(root)):p for p in paths if p.is_file()}
def original_lines(path):
 raw=read(path);assert raw and raw.endswith(b'\n');result=[]
 for line in raw.splitlines(keepends=True):
  row=decode(line);assert line==(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n').encode()
  result.append((row,hashlib.sha256(line).hexdigest()))
 return result

def audit_phases(directory,expected_status,labels):
 report=load(directory/'report.json');plan=load(directory/'plan.json')
 terminal=load(directory/'terminal-tool-original.json')
 assert report['status']==expected_status and terminal['exit_code']==0
 terminal_stdout=decode(terminal['output'])
 assert terminal_stdout['status']==report['status']
 assert terminal_stdout['report']==str(directory/'report.json')
 assert terminal_stdout['elapsed_seconds']==report['elapsed_seconds']
 assert terminal_stdout['full_linux_acceptance']==report['full_linux_acceptance']=='HOLD'
 check_id(report['plan'],directory/'plan.json');check_id(plan['driver'],directory/'driver.py')
 assert plan['execution_key']==report['execution_key']
 assert plan['selected_cpu']==report['environment']['selected_cpu']==2
 assert report['resource_limits']['cpu_count']==1
 assert report['resource_limits']['address_space_bytes_per_child']==2*1024**3
 assert report['old126_not_executed'] and report['old_formatter_UNKNOWN_unchanged']
 assert report['GitHub_runs_not_replaced'] and report['latest_owner_whole_tree_not_claimed']
 assert [p['label'] for p in report['phases']]==[p['label'] for p in plan['phases']]==labels
 phases=[]
 for phase,spec in zip(report['phases'],plan['phases'],strict=True):
  assert all(phase[k]==spec[k] for k in ('label','argv','timeout_seconds'))
  assert phase['status']=='PASS' and phase['returncode']==phase['wait_returncode']==0
  assert not phase.get('wall_timeout') and phase['evidence_errors']==[]
  assert phase['unexpected_group_cleanup_after_wait'] is False
  t=phase['termination']
  assert t['status']=='TERMINAL_CONFIRMED' and t['group_absent'] is True
  assert t['leader_returncode']==0 and t['errors']==t['signals']==[]
  assert t['pid']==phase['pid']
  assert 0<=phase['elapsed_seconds']<spec['timeout_seconds']
  for key in ('stdout','stderr','exit'):check_id(phase[key])
  assert read(directory/'commands'/(phase['label']+'.stderr'))==b''
  assert read(directory/'commands'/(phase['label']+'.exit'))==b'0\n'
  stdout=load(directory/'commands'/(phase['label']+'.stdout'))
  assert stdout['status']==('COMPILED' if directory==BUILD else 'PASS')
  phases.append(dict(label=phase['label'],elapsed_seconds=phase['elapsed_seconds'],
   actual_terminal=t,stdout=stdout,original_stdout=phase['stdout'],original_stderr=phase['stderr'],original_exit=phase['exit']))
 return report,plan,dict(status=report['status'],elapsed_seconds=report['elapsed_seconds'],
  original_report=identity(directory/'report.json'),terminal=identity(directory/'terminal-tool-original.json'),
  plan=identity(directory/'plan.json'),phases=phases)

def audit_retention(directory,label,expected_root):
 receipt_path=directory/(label+'-retention.json');receipt=load(receipt_path);check_id(receipt['archive'])
 assert receipt['original_root']==str(expected_root)
 assert receipt['full_bytes_read_back'] is receipt['report_paths_not_rewritten'] is True
 expected=receipt['files'];assert set(files(expected_root))==set(expected);members={}
 archive_raw=read(receipt['archive']['path'])
 with tarfile.open(fileobj=io.BytesIO(archive_raw),mode='r:xz') as tf:
  listed=tf.getmembers()
  assert len(listed)==len(expected) and [m.name for m in listed]==list(expected)
  for member in listed:
   name=PurePosixPath(member.name)
   assert member.isfile() and not name.is_absolute() and '..' not in name.parts and member.name not in members
   raw=tf.extractfile(member).read();row=expected[member.name]
   assert str(expected_root/member.name)==row['path']
   assert digest(raw)=={k:row[k] for k in ('bytes','sha256','git_blob')}
   assert raw==read(expected_root/member.name);members[member.name]=digest(raw)
 return dict(receipt=identity(receipt_path),archive=identity(receipt['archive']['path']),
  original_root=str(expected_root),files=members,member_count=len(members),
  uncompressed_bytes=sum(r['bytes'] for r in members.values()),all_original_member_bytes_equal_current=True)

def audit_inputs(native,host,bplan,hplan):
 manifest=load(BUILD/'source-manifest.json');binding=load(HOST/'source-binding.json')
 check_id(bplan['source_manifest']);check_id(hplan['source_manifest']);check_id(hplan['source_binding'])
 assert read(BUILD/'source-manifest.json')==read(HOST/'source-manifest162.original.json')
 assert manifest['baseline_commit']==binding['baseline_commit']=='d5699d292d1985cee4c80d8de97a51bcaaa2dae7'
 assert manifest['baseline_tree']==binding['baseline_tree']=='1e46ab42046bac1b2d78ed4bdbe081b3a8fe0b41'
 assert manifest['overlays']==binding['overlays']
 expected={r['path']:r for r in manifest['files']}
 assert len(expected)==len(manifest['files'])==manifest['available_source_count']==binding['available_source_count']==223
 assert set(files(ROOT))==set(expected)
 for name,row in expected.items():
  raw=read(ROOT/name);assert digest(raw)=={k:row[k] for k in ('bytes','sha256','git_blob')}
 for name,row in manifest['overlays'].items():
  check_id(row);assert read(row['path'])==read(ROOT/name)
 assert len(manifest['overlays'])==10
 for row in binding['original_compiler_files']:check_id(row)
 assert len(binding['original_compiler_files'])==8
 check_id(binding['disjoint_report'])
 disjoint_report=load(binding['disjoint_report']['path'])
 assert disjoint_report['source_inputs']==binding['original_report_source_inputs']
 assert len(disjoint_report['source_inputs'])==27
 for name,sha in disjoint_report['source_inputs'].items():assert digest(read(ROOT/name))['sha256']==sha
 check_id(binding['python'])
 for row in binding['host_tools'].values():check_id(row)
 assert all(native['tools']['python'][k]==binding['python'][k] for k in ('path','bytes','sha256'))
 assert host['python']==native['tools']['python']
 for name,row in native['tools'].items():check_id(row)
 for row in native['compilers'].values():check_id(row)
 for plan in (bplan,hplan):
  check_id(plan['source_peer']);assert load(plan['source_peer']['path'])['status']=='SOURCE_REVIEW_PASS'
 check_id(bplan['independent_driver_peer']);assert load(bplan['independent_driver_peer']['path'])['status']=='SOURCE_REVIEW_PASS'
 assert native['source_inputs']==host['source_inputs']
 source_rows=native['source_inputs'];assert len(source_rows)==73
 assert set(files(NATIVE/'inputs'))==set(files(OBS/'inputs'))==set(source_rows)
 for name,row in source_rows.items():
  check_id(row,ROOT/name)
  assert read(ROOT/name)==read(NATIVE/'inputs'/name)==read(OBS/'inputs'/name)
 ast_rows={}
 for name in ('tests/task_rusage_values_build_support.py','tests/test_task_rusage_values.py'):
  tree=ast.parse(read(ROOT/name),filename=str(ROOT/name));ACTIVITY['current_critical_AST_parses']+=1
  ast_rows[name]=hashlib.sha256(ast.dump(tree,include_attributes=False).encode()).hexdigest()
 expected_check=dict(current_and_saved_bytes_equal=True,current_source_count=len(source_rows),fresh_critical_ASTs=ast_rows)
 assert native['source_check']==host['source_check']==expected_check
 assert native['binding']==host['binding']
 for row in native['binding']['pinned_sources'].values():check_id(row)
 assert native['binding']['contract']==load(ROOT/'compatibility/task-rusage-values-abi.json')
 assert len(binding['native_files'])==89 and set(files(NATIVE))==set(binding['native_files'])
 for name,row in binding['native_files'].items():check_id(row,NATIVE/name)
 check_id(binding['native_report']);check_id(binding['native_build162_report']);check_id(binding['native_build162_terminal_original'])
 assert native['compiler_qualification']['report_sha256']==binding['disjoint_report']['sha256']
 for directory,result in ((NATIVE,native),(OBS,host)):
  actual=files(directory)
  wanted=set(result['all_artifacts'])|{'report.json'}
  if directory==NATIVE:wanted|={'inputs/'+name for name in source_rows}
  assert set(actual)==wanted
  for name,row in result['all_artifacts'].items():check_id(row,directory/name)
 native_original=read(NATIVE/'report.json')
 for path in (BUILD/'original-native-report.json',HOST/'native-report162.original.json',OBS/'native-report.original.json'):
  assert read(path)==native_original
 check_id(host['native_report']);check_id(host['native_report_saved'])
 assert host['native_report_saved']['path']==str(OBS/'native-report.original.json')
 check_id(host['campaign'],OBS/'campaign.json')
 return binding,dict(available_source_files=223,overlays=10,actual_component_input_files=73,
  current_and_two_saved_copies_all_bytes_equal=True,original_compiler_files=8,
  original_compiler_report_source_inputs=27,python=binding['python'],host_tools=binding['host_tools'],
  source_check=expected_check,native_output_file_count=len(files(NATIVE)),host_output_file_count=len(files(OBS)),
  native_original_copies_equal=True,baseline_commit=manifest['baseline_commit'],baseline_tree=manifest['baseline_tree'])

def elf_bytes(raw):
 assert len(raw)>=64 and raw[:7]==b'\x7fELF\x02\x01\x01'
 e=struct.unpack_from('<16sHHIQQQIHHHHHH',raw)
 assert e[1] in (1,3) and e[2:4]==(62,1) and e[8]==64
 offset,size,count,names=e[6],e[11],e[12],e[13]
 assert size==64 and 0<count<1000 and names<count and offset+size*count<=len(raw)
 table=[struct.unpack_from('<IIQQQQIIQQ',raw,offset+i*size) for i in range(count)]
 n=table[names];strings=raw[n[4]:n[4]+n[5]]
 def string(data,at):
  assert 0<=at<len(data)
  end=data.index(b'\0',at);return data[at:end].decode('ascii')
 sections={}
 for index,row in enumerate(table):
  name=string(strings,row[0]);assert name not in sections
  assert row[4]<=len(raw)
  if row[1]!=8:assert row[4]+row[5]<=len(raw)
  sections[name]=dict(index=index,type=row[1],flags=row[2],address=row[3],offset=row[4],
    size=row[5],link=row[6],info=row[7],alignment=row[8],entry_size=row[9],
    data=raw[row[4]:row[4]+row[5]] if row[1]!=8 else b'')
 symbols={};undefined=[]
 for section in sections.values():
  if section['type'] not in (2,11):continue
  assert section['entry_size']==24 and section['size']%24==0 and section['link']<count
  st=table[section['link']];names_data=raw[st[4]:st[4]+st[5]]
  for index in range(section['size']//24):
   name_at,info,other,shndx,value,length=struct.unpack_from('<IBBHQQ',section['data'],index*24)
   name=string(names_data,name_at)
   if name and shndx==0:undefined.append(name)
   if section['type']==2 and name:
    assert name not in symbols
    symbols[name]=dict(index=index,info=info,other=other,section=shndx,value=value,size=length)
 return dict(type=e[1],sections=sections,symbols=symbols,undefined=undefined)

def metadata_records(raw):
 assert raw[:8]==b'HIALVW01' and struct.unpack_from('<3Q',raw,8)==(1,3,320)
 assert len(raw)==32+3*320
 result=[]
 for i in range(3):
  at=32+320*i;kind,length,arity,typ,effects=struct.unpack_from('<5Q',raw,at)
  assert arity<=16 and 0<length<=128
  params=list(struct.unpack_from('<'+str(arity)+'Q',raw,at+40))
  result.append(dict(kind=kind,name=raw[at+168:at+168+length].decode('ascii'),parameters=params,
    result=typ,effects=effects,register_words=sum(2 if p in (6,7) else 1 for p in params),
    symbol=struct.unpack_from('<Q',raw,at+296)[0],calls=struct.unpack_from('<Q',raw,at+304)[0],
    contract=struct.unpack_from('<Q',raw,at+312)[0]))
 return result

def audit_native_bytes(native):
 assert native['status']=='COMPILED' and native['subject_entry_calls']==0
 assert native['completed_component_source_pairs']==1 and native['completed_component_compiles']==2
 assert native['compiler_invocation_total'] is None
 assert native['native_admission_gate_executed'] is True and native['host_runtime_qualified'] is False
 for key,value in [('object_count',1),('record_count',3),('external_relocations',0),('export_count',3),('metadata_bytes',992)]:
  assert native[key]==value
 objpath=NATIVE/'objects/task-rusage-values.o'
 raw=read(objpath)
 assert raw==read(NATIVE/'objects/task-rusage-values.compile-0.stdout')==read(NATIVE/'objects/task-rusage-values.compile-1.stdout')
 assert read(NATIVE/'objects/task-rusage-values.compile-0.stderr')==read(NATIVE/'objects/task-rusage-values.compile-1.stderr')==b''
 assert read(NATIVE/'objects/task-rusage-values.hepta')==read(ROOT/'src/task_rusage_values.hepta')
 for row in native['compile_files'].values():check_id(row)
 for row in native['gate_files'].values():check_id(row)
 check_id(native['shared_library']);shared_raw=read(native['shared_library']['path'])
 obj=elf_bytes(raw);shared=elf_bytes(shared_raw)
 assert obj['type']==1 and shared['type']==3 and not obj['undefined'] and not shared['undefined']
 for parsed in (obj,shared):
  assert all(s['size']==0 for s in parsed['sections'].values() if s['type'] in (4,9))
  meta=parsed['sections']['.hia.abi']
  assert (meta['type'],meta['flags'],meta['alignment'],meta['size'])==(1,0,8,992)
 assert obj['sections']['.text']['data']==shared['sections']['.text']['data']
 assert obj['sections']['.hia.abi']['data']==shared['sections']['.hia.abi']['data']
 objtext=obj['sections']['.text'];text=shared['sections']['.text']
 records=metadata_records(obj['sections']['.hia.abi']['data'])
 wanted=[]
 for i,op in enumerate(OPS):
  params=[6,6,7] if op=='merge' else [6,7]
  wanted.append(dict(kind=2,name=EXPORTS[op],parameters=params,result=1,effects=14,
    register_words=2*len(params),symbol=obj['symbols'][EXPORTS[op]]['index'],calls=0,contract=1))
 assert records==wanted
 exports={name:s for name,s in obj['symbols'].items() if s['info']==18 and s['section']==objtext['index']}
 assert set(exports)==set(EXPORTS.values())
 spans=[];bindings={};bases=set()
 for name,s in exports.items():
  t=shared['symbols'][name]
  assert t['info']==18 and t['size']==s['size'] and t['section']==text['index']
  assert 0<=s['value']<s['value']+s['size']<=objtext['size']
  spans.append((s['value'],s['value']+s['size']));bases.add(t['value']-s['value'])
  bindings[name]=dict(address=t['value'],object_offset=s['value'],bytes=s['size'])
 assert len(bases)==1
 spans.sort();assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
 base=bases.pop();assert base==text['address']
 computed=dict(object_sha256=digest(raw)['sha256'],shared_sha256=digest(shared_raw)['sha256'],
  text_base=base,text_bytes=len(objtext['data']),text_sha256=digest(objtext['data'])['sha256'],
  complete_text_unchanged=True,relocations=[],exports=bindings,abi_records=records,
  metadata=dict(bytes=992,sha256=digest(obj['sections']['.hia.abi']['data'])['sha256'],alignment=8),
  ordinary_contract=1,all_three_exports_bound=True)
 assert computed==native['native_text_binding']

 stack=native['stack']
 for key in ('library','checker','decoder','policy'):check_id(stack[key])
 assert stack['library']==native['shared_library']
 assert stack['fixed_stack_bytes']==65536 and stack['additional_reserve_bytes']==4096 and stack['minimum_capacity_multiple']==3
 assert stack['complete_export_graphs_analyzed'] is stack['standalone_only'] is stack['full_runtime_stack_proof_required'] is True
 assert stack['divide_exception_freedom_proved'] is stack['actual_syscall_stack_proved'] is False
 assert set(stack['exports'])==set(EXPORTS.values())
 for name,row in stack['exports'].items():
  assert row['with_one_call_return_bytes']==row['export_stack_bytes']+8
  assert row['required_stack_bytes']==3*row['with_one_call_return_bytes']+4096<=65536
  assert row['critical_chain'][0]==bindings[name]['address'] and row['reachable_functions']>0
  for address in row['critical_chain']:assert base<=address<base+text['size']
  for address in row['explicit_trap_sites']:
   at=address-base;assert 0<=at<len(text['data'])-1 and text['data'][at:at+2]==b'\x0f\x0b'
  for address in row['possible_divide_exception_sites']:
   at=address-base;assert 0<=at<len(text['data'])-2 and text['data'][at:at+3]==b'\x48\xf7\xf1'
 worst=max(stack['exports'],key=lambda name:stack['exports'][name]['required_stack_bytes'])
 assert stack['maximum_export']==worst and stack['required_stack_bytes']==stack['exports'][worst]['required_stack_bytes']==17248
 graph=native['graph']
 assert graph['object_paths']==[str(objpath)] and graph['object_sha256']==[digest(raw)['sha256']]
 assert graph['prelink']['objects']==1 and graph['prelink']['records']==3 and graph['prelink']['relocations']==0
 assert graph['prelink']['code']==0 and graph['prelink']['admitted_object_sha256']==graph['object_sha256']
 assert graph['prelink']['output_sha256']==digest(read(NATIVE/'admission/gate-output.bin'))['sha256']
 assert graph['prelink']['workspace_sha256']==digest(read(NATIVE/'admission/gate-workspace.bin'))['sha256']
 assert graph['prelink']['input_sha256']==digest(read(NATIVE/'admission/bundle.bin'))['sha256']
 assert graph['linked']['native_observations']==[] and graph['linked']['undefined_symbols']==[]
 assert graph['linked']['shared_sha256']==computed['shared_sha256']
 assert graph['linked']['bindings']==[dict(linked_text_sha256=computed['text_sha256'],
  object_sha256=computed['object_sha256'],only_declared_rel32_changed=True,
  original_text_sha256=computed['text_sha256'],relocations=[])]
 return dict(object_count=1,abi_records=3,exports=3,relocations=0,metadata_bytes=992,
  complete_object_and_shared_text_binding=computed,
  recorded_stack=stack,stack_arithmetic_and_reported_opcode_sites_rechecked=True,
  instruction_stack_analyzer_reexecuted=False,recorded_required_stack_bytes=17248,
  recorded_completed_component_source_pairs=1,recorded_completed_component_compiles=2,
  original_total_compiler_invocations=None,total_compiler_count_not_invented=True,
  original_native_gate_executed=True,build_subject_entries=0),shared

def result_bytes(operation,arguments,before):
 assert tuple(map(len,(*arguments,before)))==SHAPES[operation]
 def raw_values(raw):
  v=struct.unpack('<11Q',raw)
  if v[0]!=1 or not 10<=v[1]<64:return None
  return v
 if operation=='normalize':
  v=struct.unpack('<12Q',arguments[0])
  if v[0]!=1 or not 10<=v[1]<64 or v[2] not in (0,1):return INVALID,before
  result=(1,v[1],v[3],v[4],v[5],v[6],v[7],v[8]//512 if v[2] else 0,
          v[9]//512 if v[2] else 0,v[10],v[11])
  return 0,struct.pack('<11Q',*result)
 if operation=='merge':
  a,b=map(raw_values,arguments)
  if a is None or b is None or a[1]!=b[1]:return INVALID,before
  result=(1,a[1])+tuple(max(a[i],b[i]) if i==4 else (a[i]+b[i])&MASK for i in range(2,11))
  return 0,struct.pack('<11Q',*result)
 assert operation=='snapshot'
 v=raw_values(arguments[0])
 if v is None:return INVALID,before
 def timeval(bits):
  signed=bits if bits<(1<<63) else bits-(1<<64)
  sec,remainder=divmod(signed,1000000000)
  return sec&MASK,remainder//1000
 us,uu=timeval(v[2]);ss,su=timeval(v[3])
 result=(us,uu,ss,su,(v[4]<<(v[1]-10))&MASK,0,0,0,v[5],v[6],0,v[7],v[8],0,0,0,v[9],v[10])
 return 0,struct.pack('<18Q',*result)

def envelope(name,payload):
 def guard(side):return hashlib.sha256(('rusage-values:'+name+':'+side).encode()).digest()*2
 return guard('before')+payload+guard('after')

def audit_host(native,host,shared):
 assert host['status']=='PASS' and host['subject_entry_calls']==142
 assert host['host_runtime_qualified'] is host['native_library_loaded'] is host['all_roots_retained_to_final_readback'] is True
 assert host['native_compilation_performed'] is False
 for k in ('real_task_accounting_sampled','user_memory_access','protected_pointers_tested','fault_behavior_qualified','syscall_complete'):assert host[k] is False
 assert host['actual_getrusage_calls']==host['actual_wait4_calls']==0 and host['full_linux_acceptance']=='HOLD'
 plan=load(OBS/'campaign.json');allocations=load(OBS/'allocations.json')
 counters=load(OBS/'counters.json');final_roots=load(OBS/'final-roots.json')
 observations=original_lines(OBS/'observations.jsonl');journal=original_lines(OBS/'journal.jsonl')
 assert plan['schema']=='heptakernel.task-rusage-values-campaign.v1' and plan['seed']==0x148145
 assert set(plan['roots'])==set(allocations)==set(plan['final_payloads'])==set(final_roots)
 assert len(observations)==len(plan['calls'])==142 and len(journal)==568 and len(allocations)==286
 loaded=host['loaded'];assert loaded['library']==native['shared_library']
 assert type(loaded['load_base']) is int and loaded['load_base']>0
 text=shared['sections']['.text']
 assert loaded['text_address']==loaded['load_base']+text['address']
 assert loaded['text_bytes']==len(text['data']) and loaded['text_sha256']==digest(text['data'])['sha256']
 assert set(loaded['function_addresses'])==set(loaded['export_offsets'])==set(OPS)
 for op in OPS:
  offset=shared['symbols'][EXPORTS[op]]['value']
  assert loaded['export_offsets'][op]==offset
  assert loaded['function_addresses'][op]==loaded['load_base']+offset
 state={};spans=[]
 for name,row in plan['roots'].items():
  assert set(row)=={'id','label','bytes','initial_hex'} and row['id']==name
  initial=bytes.fromhex(row['initial_hex']);assert len(initial)==row['bytes'] and len(initial) in (88,96,144)
  state[name]=initial;a=allocations[name]
  assert set(a)=={'id','bytes','allocation_address','address','allocation_bytes'}
  assert a['id']==name and a['bytes']==len(initial)
  for k in ('bytes','allocation_address','address','allocation_bytes'):assert type(a[k]) is int and 0<a[k]<(1<<64)
  assert a['address']==a['allocation_address']+64 and a['address']%8==0
  assert a['allocation_bytes']==len(initial)+128
  end=a['allocation_address']+a['allocation_bytes'];assert end<(1<<64)
  spans.append((a['allocation_address'],end))
 spans.sort();assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
 ownership=dict(allocations=286,all_live_allocations_disjoint=True,guard_bytes_each_side=64,exact_logical_lengths=True)
 assert host['ownership']==ownership
 prefix=dict(schema='heptakernel.task-rusage-values-counter-prefix.v1',planned_entries=142,
  status='RUNNING',phase='INITIAL',attempts=0,returns=0,raw_records=0,verified=0,entry_source_checks=0,
  last_entry=None,attempts_by_operation=dict.fromkeys(OPS,0),verified_by_operation=dict.fromkeys(OPS,0))
 uses=collections.Counter();by_operation=collections.Counter();outcomes=collections.Counter();history={}
 audited=[]
 for index,(call,(observed,raw_sha)) in enumerate(zip(plan['calls'],observations,strict=True)):
  assert set(call)=={'index','label','operation','inputs','output','expected_return','before','after'}
  assert type(call['index']) is int and call['index']==index
  operation=call['operation'];assert operation in OPS
  names=[*call['inputs'],call['output']];assert len(set(names))==len(names)
  assert all(name in state for name in names)
  assert tuple(len(state[name]) for name in names)==SHAPES[operation]
  assert call['before']=={name:state[name].hex() for name in names}
  code,expected_out=result_bytes(operation,tuple(state[n] for n in call['inputs']),state[call['output']])
  ACTIVITY['independent_saved_record_arithmetic_checks']+=1
  assert type(call['expected_return']) is int and call['expected_return']==code
  expected_after={name:state[name] for name in names};expected_after[call['output']]=expected_out
  assert call['after']=={name:raw.hex() for name,raw in expected_after.items()}
  assert set(observed)=={'index','label','operation','inputs','output','return_code','roots','source_check_before','loaded_text_sha256_before','function_address'}
  for key in ('index','label','operation','inputs','output'):assert observed[key]==call[key]
  assert type(observed['return_code']) is int and 0<=observed['return_code']<=MASK and observed['return_code']==code
  assert observed['source_check_before']==host['source_check']
  assert observed['loaded_text_sha256_before']==loaded['text_sha256']
  assert observed['function_address']==loaded['function_addresses'][operation]
  assert set(observed['roots'])==set(names)
  for name in names:
   record=observed['roots'][name]
   assert set(record)=={'allocation','before_hex','after_hex'} and record['allocation']==allocations[name]
   before=bytes.fromhex(record['before_hex']);after=bytes.fromhex(record['after_hex'])
   assert before==envelope(name,state[name])
   assert after==envelope(name,expected_after[name])
   assert len(before)==len(after)==allocations[name]['allocation_bytes']
   if name in call['inputs'] or code:assert before==after
   state[name]=after[64:-64]
  uses.update(names);by_operation[operation]+=1;outcomes['success' if code==0 else 'refusal']+=1
  if call['label'].startswith('history:'):
   _,label,action=call['label'].split(':',2);history.setdefault(label,[]).append(action)

  for offset,phase in enumerate(('ATTEMPT','RETURN','RAW','VERIFIED')):
   if phase=='ATTEMPT':
    prefix['attempts']+=1;prefix['attempts_by_operation'][operation]+=1;prefix['entry_source_checks']+=1
   elif phase=='RETURN':prefix['returns']+=1
   elif phase=='RAW':prefix['raw_records']+=1
   else:
    prefix['verified']+=1;prefix['verified_by_operation'][operation]+=1;prefix['entry_source_checks']+=1
   prefix.update(phase=phase,last_entry=index)
   row,_=journal[4*index+offset]
   for key in ('planned_entries','attempts','returns','raw_records','verified','entry_source_checks','last_entry'):
    assert type(row['counters'][key]) is int
   for key in ('attempts_by_operation','verified_by_operation'):
    assert all(type(v) is int for v in row['counters'][key].values())
   wanted=dict(entry=index,operation=operation,phase=phase,counters=prefix)
   if phase in ('RAW','VERIFIED'):wanted['raw_record_sha256']=raw_sha
   if phase=='VERIFIED':wanted.update(source_check_after=host['source_check'],loaded_text_sha256_after=loaded['text_sha256'])
   assert row==wanted,('journal',index,phase)
  audited.append(dict(index=index,label=call['label'],operation=operation,actual_return=code,
   raw_record_sha256=raw_sha,root_ids=names,all_guarded_bytes_and_history_equal=True))
 prefix.update(status='PASS',phase='DONE')
 assert counters==prefix
 assert host['last_persisted_prefix']['state']=='LAST_PERSISTED_PREFIX'
 assert host['last_persisted_prefix']['terminal_subject_outcome']=='PASS'
 assert host['last_persisted_prefix']['counts']==counters
 check_id(host['last_persisted_prefix']['original'],OBS/'counters.json')
 assert set(uses)==set(state)
 assert plan['final_payloads']=={name:raw.hex() for name,raw in state.items()}
 assert final_roots=={name:envelope(name,raw).hex() for name,raw in state.items()}
 for actions in history.values():
  assert actions==['normalize-a','normalize-b','merge','snapshot','reuse-normalize','reuse-merge','reuse-snapshot']
 totals=dict(entries=len(observations),by_operation={op:by_operation[op] for op in OPS},
  allocations=len(allocations),root_uses=sum(uses.values()),reused_root_uses=sum(v-1 for v in uses.values()),
  successes=outcomes['success'],refusals=outcomes['refusal'],chained_histories=len(history),
  journal_records=len(journal),entry_source_checks=2*len(observations))
 assert totals==plan['totals']==host['totals']
 assert totals==dict(entries=142,by_operation=dict(normalize=41,merge=52,snapshot=49),allocations=286,
  root_uses=336,reused_root_uses=50,successes=110,refusals=32,chained_histories=5,journal_records=568,entry_source_checks=284)
 assert host['verification']==dict(status='PASS',**totals,full_current_and_saved_inputs=True,
  four_phase_journal_equal=True,full_original_observations=True,ordinary_disjoint_roots=True)
 return dict(status='ORIGINAL_142_RECORDS_AND_568_JOURNAL_ROWS_INDEPENDENTLY_VERIFIED',
  totals=totals,final_prefix=counters,ownership=ownership,loaded_record=loaded,
  sequential_state_uses_actual_after_bytes=True,no_roots_reset_between_reused_calls=True,
  independent_arithmetic_comparisons=ACTIVITY['independent_saved_record_arithmetic_checks'],
  entry_observation_records=audited,new_native_entries=0,
  saved_original_path=str(OBS/'report.json'))

def main():
 if not __debug__ or sys.flags.optimize:raise RuntimeError('Assertions required')
 assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
 assert sys.version_info[:2]==(3,12)
 OUT.mkdir(parents=True,exist_ok=False)
 began=time.monotonic();cpu_began=time.process_time()
 result=dict(schema='heptakernel.resource-native-original-evidence-audit168.v1',
  status='AUDIT_STARTED',auditor=identity(Path(__file__)),activity=ACTIVITY,
  project_code_execution_performed=False,new_native_entries=0,originals_modified=False,
  full_linux_acceptance='HOLD')
 try:
  b,bp,build_phases=audit_phases(BUILD,'BUILD_AND_ORIGINAL_NATIVE_REPORT_VERIFIED',['build','native-verify'])
  h,hp,host_phases=audit_phases(HOST,'HOST_AND_ORIGINAL_SAVED_REPORT_VERIFIED',['host','saved-verify'])
  assert bp['no_host_phase'] is hp['no_build_phase'] is True
  assert b['subject_component_entries']==b['host_entries']==b['direct_provider_entries']==0
  assert b['native_tool_activity_executed'] is True
  assert h['no_build_phase'] is h['saved_original_verified'] is True
  assert h['new_project_compilation_performed'] is h['new_native_objects_built'] is False
  assert b['original_native_report_unchanged'] is h['original_native_report_unchanged'] is h['original_host_report_unchanged_through_saved'] is True
  native=load(NATIVE/'report.json');host=load(OBS/'report.json')
  binding,inputs=audit_inputs(native,host,bp,hp)
  result.update(original_build=build_phases,original_host_and_saved=host_phases,source_and_tool_inputs=inputs)
  retentions={}
  for directory,label,original in ((BUILD,'after-build',NATIVE),(BUILD,'after-verify',NATIVE),
                                    (HOST,'after-host',OBS),(HOST,'after-saved',OBS)):
   retentions[label]=audit_retention(directory,label,original)
  assert retentions['after-build']['files']==retentions['after-verify']['files']
  assert read(retentions['after-build']['archive']['path'])==read(retentions['after-verify']['archive']['path'])
  assert retentions['after-host']['files']==retentions['after-saved']['files']
  assert read(retentions['after-host']['archive']['path'])==read(retentions['after-saved']['archive']['path'])
  assert len(retentions['after-build']['files'])==89 and len(retentions['after-host']['files'])==81
  for row in (b['build_original_report'],b['after_verify_original_report']):check_id(row,NATIVE/'report.json')
  for row in (h['host_original_report'],h['after_saved_original_report']):check_id(row,OBS/'report.json')
  assert set(h['after_host_files'])==set(files(OBS))
  for name,row in h['after_host_files'].items():check_id(row,OBS/name)
  for row in (b['after_build_retention'],b['after_verify_retention'],h['after_host_retention'],h['after_saved_retention']):check_id(row)
  result['original_retention_archives']=retentions
  native_audit,shared=audit_native_bytes(native)
  result['native_byte_audit']=native_audit
  expected_graph=dict(abi_records=3,exports=3,fixed_stack_bytes=65536,metadata_bytes=992,objects=1,rel32=0,required_stack_bytes=17248)
  assert b['actual_graph']==expected_graph
  host_audit=audit_host(native,host,shared);result['host_record_audit']=host_audit
  totals=host_audit['totals'];prefix=host_audit['final_prefix']
  assert h['planned_totals']==binding['planned_totals']==totals
  assert h['actual_host_entries']==142
  assert h['actual_host_counts']=={k:prefix[k] for k in ('attempts','returns','raw_records','verified',
   'entry_source_checks','attempts_by_operation','verified_by_operation')}
  for stage in host_phases['phases']:
   assert stage['stdout']==dict(status='PASS',subject_entry_calls=142,planned=totals,host_runtime_qualified=True,syscall_complete=False)
  for stage in build_phases['phases']:
   assert stage['stdout']==dict(exports=3,host_runtime_qualified=False,metadata_bytes=992,objects=1,records=3,
    relocations=0,required_stack_bytes=17248,status='COMPILED')
  assert b['baseline_commit']==h['baseline_commit']==inputs['baseline_commit']
  assert b['baseline_tree']==h['baseline_tree']==inputs['baseline_tree']
  assert b['exact_overlays']==h['exact_overlays']==binding['overlays']
  result.update(status='ORIGINAL_RESOURCE_NATIVE_EVIDENCE_PASS',
   recorded_actual_subject_entries=142,recorded_successes=110,recorded_refusals=32,
   recorded_saved_verifier_new_entries=0,recorded_build_subject_entries=0,
   recorded_native_gate_and_shared_load_activity=True,original_total_compiler_invocations=None,
   original_model_campaign_regenerated=False,original_source_discovery_function_rerun=False,
   all_original_reports_and_archives_unchanged=True,
   qualification_scope='One resource-value object; three exports; ordinary owned buffers; no actual accounting or syscall qualification',
   two_phase_build_and_two_phase_host_terminal_receipts_verified=True)
 except BaseException as error:
  result.update(status='AUDIT_FAIL',error=repr(error),traceback=traceback.format_exc())
 finally:
  try:
   for path,row in list(READ.items()):
    raw=Path(path).read_bytes();assert digest(raw)=={k:row[k] for k in ('bytes','sha256','git_blob')},path
   result['all_read_originals_unchanged_at_final_readback']=True
  except BaseException as error:
   result.update(status='AUDIT_FAIL',readback_error=repr(error))
  result['original_input_identities']=READ
  result['elapsed_seconds']=time.monotonic()-began
  result['cpu_seconds']=time.process_time()-cpu_began
  report_id=save(OUT/'report.json',result)
 print(json.dumps(dict(status=result['status'],report=report_id,activity=ACTIVITY,
  original_files_read=len(READ)),sort_keys=True))
 return 0 if result['status']=='ORIGINAL_RESOURCE_NATIVE_EVIDENCE_PASS' else 1
if __name__=='__main__':raise SystemExit(main())
