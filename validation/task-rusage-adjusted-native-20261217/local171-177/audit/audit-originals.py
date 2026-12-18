#!/usr/bin/env python3
"""Passive audit of original 171/177 bytes; no project/oracle/verifier execution."""
import ast,collections,hashlib,io,json,os,stat,struct,sys,tarfile,time,traceback
from pathlib import Path,PurePosixPath
if not __debug__ or sys.flags.optimize:
 raise RuntimeError('Audit requires assertions')
if not(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
 raise RuntimeError('Audit requires -I -S -B')
BASE=Path('/workspace/scratch/284970d60e09')
BUILD=BASE/'local-rusage-adjusted-build171'
HOST=BASE/'local-rusage-adjusted-host177'
ROOT=BUILD/'source-root'
NATIVE=Path('/tmp/heptakernel-284970-rusage-adjusted-build171/execution01/native')
OBS=Path('/tmp/heptakernel-284970-rusage-adjusted-host177/execution01/host')
HERE=BASE/'rusage-adjusted-evidence-audit184'
OUT=HERE/'attempt01'
MASK=(1<<64)-1
INVALID=(1<<64)-22
READ={};SAVED={};SAVED_AT={};DENIALS=[]
ACTIVITY=dict(project_imports=0,original_author_calls=0,original_model_calls=0,
 original_verifier_calls=0,subprocesses=0,HIA_compiler_invocations=0,
 C_compiler_invocations=0,new_prelink_calls=0,new_native_entries=0,
 independent_record_arithmetic_checks=0,fresh_source_AST_parses=0)
def audit_hook(event,args):
 if event.startswith(('subprocess.','ctypes.','socket.'))or event in(
  'os.system','os.fork','os.forkpty','os.posix_spawn','os.exec','os.spawn'):
  DENIALS.append(event);raise RuntimeError('Passive scope rejects '+event)
def digest(raw):
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
  git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
def read(path):
 p=Path(path).resolve();key=str(p)
 if p.is_file():raw=p.read_bytes();location='current_original_path'
 elif key in SAVED:raw=SAVED[key];location='exact_retained_archive_member'
 else:raise FileNotFoundError(key)
 if key in SAVED:assert raw==SAVED[key],('archive/current mismatch',key)
 row=dict(path=key,**digest(raw),read_location=location)
 if key in READ:assert READ[key]==row,('original changed',key)
 READ[key]=row
 return raw
def duplicate_guard(pairs):
 d={}
 for k,v in pairs:
  if k in d:raise ValueError('duplicate JSON key '+k)
  d[k]=v
 return d
def decode(raw):
 def nonfinite(x):raise ValueError('nonfinite '+x)
 return json.loads(raw,object_pairs_hook=duplicate_guard,parse_constant=nonfinite)
def load(path):return decode(read(path))
def identity(path):return dict(path=str(Path(path).resolve()),**digest(read(path)))
def check_id(row,path=None):
 p=Path(path or row.get('path',row.get('original_path'))).resolve()
 b=read(p);computed=digest(b)
 for k in ('bytes','sha256','git_blob'):
  if k in row:assert computed[k]==row[k],(k,str(p))
 if 'mode'in row and p.is_file():assert oct(stat.S_IMODE(p.stat().st_mode))==row['mode']
 return dict(path=str(p),**computed)
def new_json(path,value):
 raw=(json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
 path.parent.mkdir(parents=True,exist_ok=True)
 with path.open('xb')as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
 assert path.read_bytes()==raw
 return dict(path=str(path),**digest(raw))
def register_retained(path,raw,origin):
 key=str(Path(path).resolve())
 if key in SAVED:assert SAVED[key]==raw,('conflicting archived originals',key)
 SAVED[key]=raw;SAVED_AT.setdefault(key,[]).append(origin)
def archive_members(path,expected,path_field,expected_count):
 original=read(path);members={}
 with tarfile.open(fileobj=io.BytesIO(original),mode='r:xz')as tf:
  listed=tf.getmembers()
  assert len(listed)==len(expected)==expected_count
  assert len({m.name for m in listed})==len(listed)
  for member in listed:
   name=PurePosixPath(member.name)
   assert member.isfile()and not name.is_absolute()and '..'not in name.parts
   assert member.name in expected
   raw=tf.extractfile(member).read();row=expected[member.name]
   assert digest(raw)=={k:row[k]for k in ('bytes','sha256','git_blob')}
   if 'mode'in row:assert oct(member.mode)==row['mode']
   register_retained(row[path_field],raw,str(path)+'::'+member.name)
   members[member.name]=dict(**digest(raw),original_path=row[path_field])
 assert set(members)==set(expected)
 return dict(archive=identity(path),member_count=len(members),
  original_bytes=sum(v['bytes']for v in members.values()),members=members,
  every_complete_member_byte_hash_verified=True,no_extraction_performed=True)
def audit_archives():
 result={}
 for label,directory,count in (('build_full',BUILD,554),('host_full',HOST,281)):
  index=load(directory/'bundle-index.json');check_id(index['archive'])
  result[label]=archive_members(index['archive']['path'],index['members'],
   'original_path'if label=='build_full'else 'path',count)
  assert result[label]['member_count']==index['member_count']
  assert result[label]['original_bytes']==index.get('uncompressed_bytes',index.get('total_original_bytes'))
 for label,directory,count in (('after-build',BUILD,108),('after-verify',BUILD,108),
                              ('after-host',HOST,90),('after-saved',HOST,90)):
  receipt=load(directory/(label+'-retention.json'))
  check_id(receipt['archive'])
  assert receipt['full_bytes_read_back']is receipt['report_paths_not_rewritten']is True
  root=NATIVE if directory==BUILD else OBS
  assert receipt['original_root']==str(root)
  assert all(row['path']==str(root/name)for name,row in receipt['files'].items())
  result[label]=archive_members(receipt['archive']['path'],receipt['files'],'path',count)
 for a,b in (('after-build','after-verify'),('after-host','after-saved')):
  assert result[a]['members']==result[b]['members']
  assert read(result[a]['archive']['path'])==read(result[b]['archive']['path'])
 return result
def original_lines(path):
 raw=read(path);assert raw and raw.endswith(b'\n')
 result=[]
 for line in raw.splitlines(keepends=True):
  row=decode(line)
  assert line==(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n').encode()
  result.append((row,hashlib.sha256(line).hexdigest()))
 return result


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


def audit_phases(directory,status,labels):
 report=load(directory/'report.json');plan=load(directory/'plan.json')
 terminal=load(directory/'terminal-tool-original.json')
 assert report['status']==status and terminal['exit_code']==0
 announced=decode(terminal['output'])
 assert announced['status']==status and announced['report']==str(directory/'report.json')
 assert announced['elapsed_seconds']==report['elapsed_seconds']
 check_id(report['plan']);check_id(plan['driver'])
 assert report['execution_key']==plan['execution_key']
 assert report['environment']['selected_cpu']==plan['selected_cpu']==3
 assert report['resource_limits']['cpu_count']==1
 assert report['resource_limits']['address_space_bytes_per_child']==2*1024**3
 assert report['full_linux_acceptance']=='HOLD'and report['GitHub_runs_not_replaced']
 assert [p['label']for p in report['phases']]==[p['label']for p in plan['phases']]==labels
 rows=[]
 for phase,spec in zip(report['phases'],plan['phases'],strict=True):
  assert all(phase[k]==spec[k]for k in ('label','argv','timeout_seconds'))
  assert phase['status']=='PASS'and phase['returncode']==phase['wait_returncode']==0
  assert not phase.get('wall_timeout')and phase['evidence_errors']==[]
  assert phase['unexpected_group_cleanup_after_wait']is False
  t=phase['termination']
  assert t['status']=='TERMINAL_CONFIRMED'and t['group_absent']is True
  assert t['leader_returncode']==0 and t['signals']==t['errors']==[]
  assert t['pid']==phase['pid']and 0<=phase['elapsed_seconds']<spec['timeout_seconds']
  for key in ('stdout','stderr','exit'):check_id(phase[key])
  assert read(directory/'commands'/(phase['label']+'.stderr'))==b''
  assert read(directory/'commands'/(phase['label']+'.exit'))==b'0\n'
  original_stdout=load(directory/'commands'/(phase['label']+'.stdout'))
  rows.append(dict(label=phase['label'],elapsed_seconds=phase['elapsed_seconds'],termination=t,
   original_stdout=phase['stdout'],stdout=original_stdout,original_stderr=phase['stderr'],original_exit=phase['exit']))
 return report,plan,dict(status=status,original_report=identity(directory/'report.json'),
  original_terminal=identity(directory/'terminal-tool-original.json'),elapsed_seconds=report['elapsed_seconds'],phases=rows)

def audit_inputs(native,host,bp,hp):
 manifest=load(BUILD/'source-manifest.json');freeze=load(HOST/'host-freeze.json')
 check_id(bp['source_manifest']);check_id(hp['source_manifest']);check_id(hp['host_freeze']);check_id(hp['host'])
 expected={r['path']:r for r in manifest['files']}
 assert len(expected)==len(manifest['files'])==manifest['available_source_count']==231
 assert manifest['source_root']==str(ROOT)and manifest['source_overlay_not_a_git_tree']and not manifest['whole_checkout_claimed']
 if ROOT.is_dir():
  current={str(p.relative_to(ROOT))for p in ROOT.rglob('*')if p.is_file()}
  assert current==set(expected)
 for name,row in expected.items():
  assert not (ROOT/name).is_symlink()
  check_id(row,ROOT/name)
 for row in manifest['source_freezes'].values():check_id(row)
 for row in (manifest['caller166_source_peer'],manifest['caller166_static_report']):check_id(row)
 for plan in (bp,hp):
  for key in ('source_peer','source_review','review','source_only_check'):
   if key in plan:check_id(plan[key])
 assert native['source_inputs']==host['source_inputs']and len(native['source_inputs'])==80
 for name,row in native['source_inputs'].items():
  assert row['path']==str(ROOT/name)
  check_id(row);assert read(ROOT/name)==read(NATIVE/'inputs'/name)==read(OBS/'inputs'/name)
 parsed={}
 for name in native['source_check']['fresh_critical_ASTs']:
  tree=ast.parse(read(ROOT/name),filename=str(ROOT/name));ACTIVITY['fresh_source_AST_parses']+=1
  parsed[name]=hashlib.sha256(ast.dump(tree,include_attributes=False).encode()).hexdigest()
 expected_native=dict(current_and_saved_bytes_equal=True,current_source_count=80,fresh_critical_ASTs=parsed)
 assert native['source_check']==expected_native and len(parsed)==4
 tree=ast.parse(read(HOST/'host.py'),filename=str(HOST/'host.py'));ACTIVITY['fresh_source_AST_parses']+=1
 host_ast=hashlib.sha256(ast.dump(tree,include_attributes=False).encode()).hexdigest()
 assert host_ast==freeze['host_ast_sha256']==host['host_ast_sha256']
 assert read(HOST/'host.py')==read(OBS/'tool/host.py')
 assert read(HOST/'host-freeze.json')==read(OBS/'tool/host-freeze.json')
 availability=dict(all_original_files_equal=True,available_source_count=231,overlay_not_whole_checkout=True)
 checked=dict(available_sources=availability,external_host_AST=host_ast,
  external_host_current_and_saved_equal=True,native_sources=expected_native,original_171_saved_inputs_equal=True)
 assert checked==host['source_check']
 for row in freeze['original_compiler_files']:check_id(row)
 assert len(freeze['original_compiler_files'])==8
 compiler_report=load(BASE/'local-toolchain113/ci-restored/link-disjoint-compiler/report.json')
 assert len(compiler_report['source_inputs'])==27
 for name,value in compiler_report['source_inputs'].items():assert digest(read(ROOT/name))['sha256']==value
 assert digest(read(BASE/'local-toolchain113/ci-restored/link-disjoint-compiler/report.json'))['sha256']==native['compiler_qualification']['report_sha256']
 for row in native['compilers'].values():check_id(row)
 for row in native['tools'].values():check_id(row)
 for key in ('host','python','objdump','native_report','durable_native_report','source_manifest',
             'original_build_evidence_bundle','original_build_handoff','original_build_report','shared_library'):
  check_id(freeze[key])
 assert host['python']==freeze['python']==native['tools']['python']
 assert host['binding']==native['binding']
 for name,row in native['binding']['pinned_sources'].items():
  assert row['path']==str(ROOT/name);check_id(row)
 for directory,report in ((NATIVE,native),(OBS,host)):
  for name,row in report['all_artifacts'].items():
   assert row['path']==str(directory/name);check_id(row)
  expected_files=set(report['all_artifacts'])|{'report.json'}
  if directory==NATIVE:expected_files|={'inputs/'+n for n in native['source_inputs']}
  assert len(expected_files)==(108 if directory==NATIVE else 90)
  recorded=load((BUILD if directory==NATIVE else HOST)/('after-verify-retention.json'if directory==NATIVE else 'after-saved-retention.json'))
  assert set(recorded['files'])==expected_files
  if directory.is_dir():assert {str(p.relative_to(directory))for p in directory.rglob('*')if p.is_file()}==expected_files
 assert read(NATIVE/'report.json')==read(BUILD/'original-native-report.json')==read(OBS/'native-report.original.json')
 restore=load(HOST/'restoration171/report.json');check_id(hp['native_restoration'])
 assert restore['status']=='EXACT_ARCHIVE_BYTES_RESTORED_ONLY'
 assert restore['compiler_invocations']==restore['native_library_loads']==restore['native_verifier_runs']==restore['subject_entries']==0
 assert restore['files_restored']==108 and restore['original_target']==str(NATIVE)
 assert restore['readback_is_not_new_build_or_native_execution']and restore['original_report_bytes_and_absolute_paths_unchanged']
 check_id(restore['archive']);check_id(restore['original_retention']);check_id(restore['native_report'])
 assert set(restore['files'])==set(load(BUILD/'after-verify-retention.json')['files'])
 for name,row in restore['files'].items():check_id(row,NATIVE/name)
 counter=load(HOST/'counter-io-source-check03/report.json')
 assert counter['status']=='EXACT_AST_PYTHON_COUNTER_IO_CHECKS_PASS'and counter['synthetic_python_only']
 assert counter['case_count']==len(counter['checks'])==16
 assert counter['actual_native_entries']==counter['actual_ctypes_payload_allocations']==0
 check_id(counter['host']);check_id(counter['driver']);check_id(counter['prior_actual_source_prepare'])
 return dict(available_source_files=231,actual_component_input_files=80,
  current_and_native_and_host_saved_bytes_equal=True,original_compiler_files=8,original_compiler_report_source_inputs=27,
  fresh_source_ASTs=parsed,external_host_AST=host_ast,source_check=checked,source_path_discovery_not_reexecuted=True,
  native_output_files=108,host_output_files=90,original_restoration_receipt=identity(HOST/'restoration171/report.json'),
  restoration_was_not_new_build_or_execution=True,prior_counter_IO_check=identity(HOST/'counter-io-source-check03/report.json'),
  prior_synthetic_IO_checks=16,prior_synthetic_IO_checks_rerun=False)


def metadata_records(raw,count):
 assert raw[:8]==b'HIALVW01'and struct.unpack_from('<3Q',raw,8)==(1,count,320)
 assert len(raw)==32+count*320
 result=[]
 for i in range(count):
  at=32+320*i;kind,length,arity,typ,effects=struct.unpack_from('<5Q',raw,at)
  assert arity<=16 and 0<length<=128
  params=list(struct.unpack_from('<'+str(arity)+'Q',raw,at+40))
  result.append(dict(kind=kind,name=raw[at+168:at+168+length].decode('ascii'),parameters=params,
   result=typ,effects=effects,register_words=sum(2 if p in(6,7)else 1 for p in params),
   symbol=struct.unpack_from('<Q',raw,at+296)[0],calls=struct.unpack_from('<Q',raw,at+304)[0],
   contract=struct.unpack_from('<Q',raw,at+312)[0]))
 return result
def audit_native(native):
 assert native['status']=='COMPILED'and native['subject_entry_calls']==native['host_entries']==native['direct_provider_entry_calls']==0
 assert native['compiler_invocation_total']is None
 assert native['completed_component_compiles']==6 and native['completed_component_source_pairs']==3
 roles=['caller','cputime','rusage']
 assert native['completed_roles']==roles
 assert (native['object_count'],native['record_count'],native['export_count'],native['external_relocations'],native['metadata_bytes'])==(3,8,5,3,2656)
 shared_raw=read(native['shared_library']['path']);check_id(native['shared_library'])
 shared=elf_bytes(shared_raw);text=shared['sections']['.text']
 assert shared['type']==3 and shared['undefined']==[]
 assert all(s['size']==0 for s in shared['sections'].values()if s['type']in(4,9))
 expected_records={
 'caller':[('native_task_rusage_adjusted_snapshot',2,[6,6,7]),('native_task_cputime_adjust_values',1,[6,7,7]),
   ('native_task_rusage_normalize_sample',1,[6,7]),('native_task_rusage_snapshot',1,[6,7])],
 'cputime':[('native_task_cputime_adjust_values',2,[6,7,7])],
 'rusage':[('native_task_rusage_normalize_sample',2,[6,7]),('native_task_rusage_merge',2,[6,6,7]),
   ('native_task_rusage_snapshot',2,[6,7])]}
 stems={'caller':'adjusted-rusage-snapshot','cputime':'cputime-values','rusage':'rusage-values'}
 sources={'caller':'task_rusage_adjusted_snapshot.hepta','cputime':'task_cputime_values.hepta','rusage':'task_rusage_values.hepta'}
 object_results={};metadata=[];spans=[];all_exports={};graph_bindings=[];all_relocations=[]
 for role in roles:
  path=NATIVE/'objects'/(stems[role]+'.o');raw=read(path);obj=elf_bytes(raw)
  assert obj['type']==1
  for generation in(0,1):
   assert raw==read(NATIVE/'objects'/(stems[role]+'.compile-'+str(generation)+'.stdout'))
   assert read(NATIVE/'objects'/(stems[role]+'.compile-'+str(generation)+'.stderr'))==b''
  source=read(NATIVE/'objects'/(stems[role]+'.hepta'))
  assert source==read(ROOT/'src'/sources[role])
  row=native['object_rows'][role]
  assert row['path']==str(path)and row['object_sha256']==digest(raw)['sha256']
  assert row['source_sha256']==digest(source)['sha256']and row['empty_PATH_identical_compiles']==2
  assert row['compiler_sha256']==native['compilers']['disjoint']['sha256']
  section=obj['sections']['.text'];meta=obj['sections']['.hia.abi']
  assert(meta['type'],meta['flags'],meta['alignment'],meta['size'])==(1,0,8,32+320*len(expected_records[role]))
  records=metadata_records(meta['data'],len(expected_records[role]))
  wanted=[]
  for name,kind,params in expected_records[role]:
   wanted.append(dict(kind=kind,name=name,parameters=params,result=1,effects=14,
    register_words=sum(2 if p in(6,7)else 1 for p in params),symbol=obj['symbols'][name]['index'],
    calls=1 if kind==1 else 0,contract=1))
  assert records==wanted==row['abi']
  assert sorted(set(obj['undefined']))==sorted(name for name,kind,_ in expected_records[role]if kind==1)
  exports={n:s for n,s in obj['symbols'].items()if s['info']==18 and s['section']==section['index']}
  assert set(exports)=={name for name,kind,_ in expected_records[role]if kind==2}
  bases={shared['symbols'][name]['value']-s['value']for name,s in exports.items()}
  assert len(bases)==1;base=bases.pop();assert base>=text['address']and base+section['size']<=text['address']+text['size']
  spans.append((base,base+section['size']))
  bindings={}
  for name,s in exports.items():
   linked=shared['symbols'][name]
   assert linked['info']==18 and linked['section']==text['index']and linked['size']==s['size']
   assert 0<=s['value']<s['value']+s['size']<=section['size']
   bindings[name]=dict(address=linked['value'],bytes=s['size'],object_offset=s['value'])
   assert name not in all_exports;all_exports[name]=bindings[name]
  patched=bytearray(section['data']);relocations=[];relocation_spans=[]
  index_to_name={s['index']:name for name,s in obj['symbols'].items()}
  for rel in obj['sections'].values():
   if rel['type']not in(4,9):continue
   assert rel['type']==4 and rel['entry_size']==24 and rel['size']%24==0
   assert rel['info']==section['index']
   for at in range(0,rel['size'],24):
    offset,info,addend=struct.unpack_from('<QQq',rel['data'],at)
    assert info&0xffffffff==4 and addend==-4
    name=index_to_name[info>>32];assert name in {n for n,k,_ in expected_records[role]if k==1}
    assert 0<offset<=len(patched)-4 and section['data'][offset-1]==0xe8
    assert section['data'][offset:offset+4]==b'\0'*4
    target=shared['symbols'][name]['value'];delta=target+addend-(base+offset)
    assert -(1<<31)<=delta<(1<<31)
    patched[offset:offset+4]=struct.pack('<i',delta)
    relocations.append(dict(address=target,displacement=delta,offset=offset,target=name))
    relocation_spans.append((offset,offset+4))
  relocation_spans.sort();assert all(a[1]<=b[0]for a,b in zip(relocation_spans,relocation_spans[1:]))
  assert len(relocations)==(3 if role=='caller'else 0)
  linked_bytes=text['data'][base-text['address']:base-text['address']+section['size']]
  assert bytes(patched)==linked_bytes
  actual=dict(abi_records=records,exports=bindings,linked_text_sha256=digest(linked_bytes)['sha256'],
   object_sha256=digest(raw)['sha256'],original_text_sha256=digest(section['data'])['sha256'],
   relocations=relocations,text_base=base,text_bytes=section['size'])
  assert actual==native['native_text_binding']['objects'][role]
  assert row['text_bytes']==section['size']and row['text_sha256']==actual['original_text_sha256']
  object_results[role]=actual;metadata.append(meta['data']);all_relocations.extend(relocations)
  graph_bindings.append(dict(linked_text_sha256=actual['linked_text_sha256'],object_sha256=actual['object_sha256'],
   only_declared_rel32_changed=True,original_text_sha256=actual['original_text_sha256'],
   relocations=[dict(displacement=r['displacement'],offset=r['offset'],symbol=r['target'])for r in relocations]))
 spans.sort();assert all(a[1]<=b[0]for a,b in zip(spans,spans[1:]))and len(all_exports)==5 and len(all_relocations)==3
 assert spans[0][0]==text['address']and spans[-1][1]==text['address']+text['size']
 meta=shared['sections']['.hia.abi']
 assert(meta['type'],meta['flags'],meta['alignment'],meta['size'])==(1,0,8,2656)
 assert meta['data']==b''.join(metadata)
 complete=dict(address=text['address'],bytes=text['size'],sha256=digest(text['data'])['sha256'])
 assert complete==native['native_text_binding']['linked_complete_text']
 assert complete['bytes']==30226
 mb=native['native_text_binding']['metadata']
 assert mb==dict(alignment=8,bytes=2656,complete_original_sections_concatenated=True,
  explicit_link_order=roles,extra_padding_bytes=0,record_counts=[4,1,3],sha256=digest(meta['data'])['sha256'])
 for key in('all_five_exports_preserved','complete_provider_texts_preserved','nonoverlapping_whole_texts','only_three_declared_rel32_changed'):
  assert native['native_text_binding'][key]is True
 assert native['native_text_binding']['ordinary_contract']==1 and native['native_text_binding']['mixed_privileged_prelink_claim']is False
 graph=native['graph'];pre=graph['prelink'];linked=graph['linked']
 assert graph['object_paths']==[str(NATIVE/'objects'/(stems[r]+'.o'))for r in roles]
 assert graph['object_sha256']==[object_results[r]['object_sha256']for r in roles]
 assert pre['admitted_object_sha256']==graph['object_sha256']
 assert(pre['code'],pre['objects'],pre['records'],pre['relocations'])==(0,3,8,3)
 for field,name in(('input_sha256','bundle.bin'),('output_sha256','gate-output.bin'),('workspace_sha256','gate-workspace.bin')):
  assert pre[field]==digest(read(NATIVE/'admission'/name))['sha256']
 assert linked['bindings']==graph_bindings and linked['native_observations']==[]and linked['undefined_symbols']==[]
 assert linked['shared_sha256']==digest(shared_raw)['sha256']
 gate=native['tool_compile_receipts']['prelink_gate']
 assert gate==pre['native_gate']and native['native_admission_gate_executed']
 assert read(NATIVE/'admission/gate.o')==read(NATIVE/'admission/gate.stdout')
 assert read(NATIVE/'admission/gate.stderr')==b''
 assert gate['object_sha256']==digest(read(NATIVE/'admission/gate.o'))['sha256']
 assert gate['source_sha256']==digest(read(NATIVE/'admission/gate.hepta'))['sha256']
 gate_elf=elf_bytes(read(NATIVE/'admission/gate.so'))
 assert gate['loaded_complete_text_sha256']==digest(gate_elf['sections']['.text']['data'])['sha256']
 stack=native['stack']
 for key in('library','checker','decoder','policy'):check_id(stack[key])
 assert stack['library']==native['shared_library']
 assert(stack['fixed_stack_bytes'],stack['minimum_capacity_multiple'],stack['additional_reserve_bytes'])==(65536,3,4096)
 assert stack['standalone_only']and stack['full_runtime_stack_proof_required']and stack['complete_export_graphs_analyzed']
 assert not stack['divide_exception_freedom_proved']and not stack['actual_syscall_stack_proved']
 assert set(stack['exports'])==set(all_exports)
 for name,s in stack['exports'].items():
  assert s['with_one_call_return_bytes']==s['export_stack_bytes']+8
  assert s['required_stack_bytes']==3*(s['export_stack_bytes']+8)+4096<=65536
  assert s['critical_chain'][0]==all_exports[name]['address']
  for address in s['critical_chain']:assert any(lo<=address<hi for lo,hi in spans)
  for address in s['explicit_trap_sites']:
   at=address-text['address'];assert text['data'][at:at+2]==b'\x0f\x0b'
  for address in s['possible_divide_exception_sites']:
   at=address-text['address'];assert text['data'][at:at+3]==b'\x48\xf7\xf1'
 worst=max(stack['exports'],key=lambda n:stack['exports'][n]['required_stack_bytes'])
 assert stack['maximum_export']==worst and stack['required_stack_bytes']==stack['exports'][worst]['required_stack_bytes']==23488
 return dict(object_count=3,ABI_records=8,export_count=5,external_rel32=3,metadata_bytes=2656,
  whole_text=complete,objects=object_results,all_five_exports=all_exports,
  full_metadata_sha256=digest(meta['data'])['sha256'],recorded_stack=stack,
  recorded_stack_arithmetic_and_opcode_sites_rechecked=True,instruction_stack_analyzer_rerun=False,
  original_completed_component_compiles=6,original_completed_source_pairs=3,
  original_total_compiler_invocations=None,original_prelink_tool_activity_preserved=True,
  build_subject_entries=0,new_native_entries=0),shared



def word_bytes(*words):return struct.pack('<'+str(len(words))+'Q',*words)
def words(raw,n):
 assert len(raw)==8*n
 return struct.unpack('<'+str(n)+'Q',raw)
def adjusted_record_expected(current,sample,work):
 """Independent big-integer specification; no original model function called."""
 assert (len(current),len(sample),len(work))==(40,96,536)
 cur_version,mode,user,system,runtime=words(current,5)
 prior_version,prior_user,prior_system=words(work[144:168],3)
 result=bytearray(work)
 result[168:192]=work[144:168]
 result[208:304]=sample
 reason=None;new_prior=(prior_version,prior_user,prior_system)
 if cur_version!=1 or prior_version!=1 or mode not in (0,1):
  reason='complete-u64 CPU header or mode'
 elif mode==1:
  pair=(user,system)
 else:
  total_prior=prior_user+prior_system
  if total_prior>MASK:
   reason='previous sum outside u64 domain'
  elif total_prior>=runtime:
   pair=(prior_user,prior_system)
  elif system==0:
   pair=(runtime-prior_system,prior_system)
   new_prior=(1,*pair)
  elif user==0:
   proposed_system=runtime
   bounded_system=max(prior_system,proposed_system)
   bounded_user=runtime-bounded_system
   if bounded_user<prior_user:bounded_user=prior_user;bounded_system=runtime-bounded_user
   pair=(bounded_user,bounded_system);new_prior=(1,*pair)
  elif user+system>MASK:
   reason='active current sum outside u64 domain'
  else:
   proposed_system=(system*runtime)//(user+system)
   bounded_system=max(prior_system,proposed_system)
   bounded_user=runtime-bounded_system
   if bounded_user<prior_user:bounded_user=prior_user;bounded_system=runtime-bounded_user
   pair=(bounded_user,bounded_system);new_prior=(1,*pair)
 if reason is not None:
  return INVALID,bytes(result),'cpu_refused',dict(reason=reason,adjusted_pair=None,staged_previous_changed=False)
 assert all(0<=x<=MASK for x in pair+new_prior)
 result[168:192]=word_bytes(*new_prior)
 result[192:208]=word_bytes(*pair)
 result[232:248]=word_bytes(*pair)
 version,page,enabled,_,_,peak,minor,major,read_count,write_count,voluntary,involuntary=words(sample,12)
 detail=dict(adjusted_pair=list(pair),staged_previous=list(new_prior),
  staged_previous_changed=result[168:192]!=work[144:168],
  original_sample_cpu_replaced=sample[24:40]!=word_bytes(*pair))
 if version!=1 or not 10<=page<64 or enabled not in(0,1):
  return INVALID,bytes(result),'normalize_refused',dict(detail,reason='complete-u64 sample header, page, or config')
 raw=(1,page,*pair,peak,minor,major,read_count//512 if enabled else 0,
      write_count//512 if enabled else 0,voluntary,involuntary)
 result[304:392]=word_bytes(*raw)
 projected=[]
 for value in pair:
  signed=value if value<(1<<63)else value-(1<<64)
  seconds,nanoseconds=divmod(signed,1000000000)
  projected.extend((seconds&MASK,nanoseconds//1000))
 public=(*projected,(peak*(1<<(page-10)))&MASK,0,0,0,minor,major,0,
         raw[7],raw[8],0,0,0,voluntary,involuntary)
 assert len(public)==18
 result[392:536]=word_bytes(*public)
 result[:144]=result[392:536]
 result[144:168]=result[168:192]
 return 0,bytes(result),'success',dict(detail,projected_words=list(public))
def guard(root,side):
 return hashlib.sha256(('adjusted-rusage177:'+root+':'+side).encode()).digest()*2
def envelope(root,payload):return guard(root,'before')+payload+guard(root,'after')
def exact_hex(text):
 assert type(text)is str and len(text)%2==0
 raw=bytes.fromhex(text)
 assert raw.hex()==text
 return raw
def audit_host(native,host,shared):
 assert host['schema']=='heptakernel.local-adjusted-rusage-host177.v1'
 assert host['status']=='PASS'and host['host_runtime_qualified']is True
 assert host['native_library_loaded']is host['all_roots_retained_to_final_readback']is True
 assert host['direct_provider_entry_calls']==host['additional_object_compiles']==host['additional_prelink_gate_calls']==0
 assert host['indirect_provider_entry_calls']is None and not host['indirect_provider_call_counts_measured']
 for key in('actual_cputime_accounting_calls','actual_getrusage_calls','actual_wait4_calls'):
  assert type(host[key])is int and host[key]==0
 for key in('concurrent_access_qualified','fault_behavior_qualified','intermediate_store_order_observed',
  'normal_snapshot_refusal_forced','protected_pointers_tested','provider_control_objects_used',
  'real_task_accounting_sampled','syscall_complete','user_memory_access'):
  assert host[key]is False
 assert host['full_linux_acceptance']=='HOLD'
 assert host['audit']==dict(mode='host',readonly_decoder_processes=2,rejected_events=[],subject_library_loads=1)
 check_id(host['host']);check_id(host['host_freeze']);check_id(host['native_report']);check_id(host['native_report_saved'])
 check_id(host['campaign'])
 campaign=load(OBS/'campaign.json');allocations=load(OBS/'allocations.json');final=load(OBS/'final-roots.json')
 records=original_lines(OBS/'observations.jsonl');journal=original_lines(OBS/'journal.jsonl')
 assert campaign['expected_values_computed_before_subject_entries']is True
 assert campaign['indirect_provider_call_counts_not_measured']is True
 assert campaign['ordinary_fixed_source_baseline_only']is True and campaign['snapshot_refusal_path_not_forced']is True
 roots=campaign['roots'];calls=campaign['calls']
 assert len(roots)==len(allocations)==len(final)==99 and set(roots)==set(allocations)==set(final)
 assert len(calls)==len(records)==host['subject_entry_calls']==50 and len(journal)==200
 state={};intervals=[];allocation_rows={}
 for key,row in roots.items():
  assert row['id']==key and set(row)=={'id','label','bytes','initial_hex'}
  payload=exact_hex(row['initial_hex'])
  assert type(row['bytes'])is int and row['bytes']==len(payload)and row['bytes']in(40,96,536)
  state[key]=payload
  a=allocations[key]
  assert set(a)=={'id','bytes','allocation_address','address','allocation_bytes'}
  assert a['id']==key and a['bytes']==row['bytes']
  assert all(type(a[k])is int for k in('bytes','allocation_address','address','allocation_bytes'))
  assert a['allocation_bytes']==row['bytes']+128
  assert 0<a['allocation_address']<a['address']==a['allocation_address']+64
  assert a['address']%8==0 and a['allocation_address']+a['allocation_bytes']<=MASK
  intervals.append((a['allocation_address'],a['allocation_address']+a['allocation_bytes'],key))
  allocation_rows[key]=a
 intervals.sort();assert all(left[1]<=right[0]for left,right in zip(intervals,intervals[1:]))
 assert host['ownership']==dict(all_live_allocations_disjoint=True,allocations=99,
  exact_logical_lengths=True,guard_bytes_each_side=64)
 loaded=host['loaded'];check_id(loaded['library'])
 assert loaded['library']=={k:native['shared_library'][k]for k in loaded['library']}
 text=shared['sections']['.text'];text_sha=digest(text['data'])['sha256']
 entry=shared['symbols']['native_task_rusage_adjusted_snapshot']['value']
 assert all(type(loaded[k])is int for k in('export_offset','function_address','load_base','text_address','text_bytes'))
 assert loaded['export_offset']==entry and loaded['function_address']==loaded['load_base']+entry
 assert loaded['text_address']==loaded['load_base']+text['address']
 assert loaded['text_bytes']==text['size']and loaded['text_sha256']==text_sha
 assert 0<loaded['load_base']<=loaded['text_address']<loaded['text_address']+text['size']<=MASK
 prefix=dict(schema='heptakernel.adjusted-rusage-fact-prefix177.v1',planned_entries=50,phase='INITIAL',
  attempts=0,returns=0,raw_records=0,verified=0,source_checks=0,verified_successes=0,verified_refusals=0,
  verified_dispositions=dict(cpu_refused=0,normalize_refused=0,success=0),last_entry=None)
 decisions=[];histories={};uses=collections.Counter();modes=collections.Counter();dispositions=collections.Counter()
 refreshes=continuity=private_advances=sample_replacements=0
 for i,(call,(row,record_sha))in enumerate(zip(calls,records,strict=True)):
  assert type(call['index'])is int and call['index']==row['index']==i
  for k in('label','roots','history','refresh_current_hex','refresh_sample_hex'):assert call[k]==row[k]
  assert set(row)=={'index','label','roots','history','refresh_current_hex','refresh_sample_hex',
   'return_code','source_check_before','loaded_text_sha256_before','function_address','buffers'}
  keys=call['roots'];assert len(keys)==len(set(keys))==3 and all(k in roots for k in keys)
  assert [roots[k]['bytes']for k in keys]==[40,96,536]and set(row['buffers'])==set(keys)
  assert set(call['pre_refresh'])==set(call['before'])==set(call['after'])==set(keys)
  before_refresh={k:state[k]for k in keys}
  for key in keys:
   observed=row['buffers'][key]
   assert set(observed)=={'allocation','pre_refresh_hex','before_hex','after_hex'}
   assert observed['allocation']==allocations[key]
   assert exact_hex(observed['pre_refresh_hex'])==envelope(key,state[key])
   assert exact_hex(call['pre_refresh'][key])==state[key]
   uses[key]+=1
  history=call['history']
  if history is not None:
   assert type(history)is str and history
   if history in histories:
    prior=histories[history][-1]
    assert prior['roots']==keys and prior['index']==i-1
    assert before_refresh[keys[2]]==prior['work_after']
    assert call['refresh_current_hex']is not None and call['refresh_sample_hex']is not None
    continuity+=1
   else:
    histories[history]=[]
    assert call['refresh_current_hex']is None and call['refresh_sample_hex']is None
  else:assert call['refresh_current_hex']is None and call['refresh_sample_hex']is None
  for key,field in zip(keys[:2],('refresh_current_hex','refresh_sample_hex'),strict=True):
   if call[field]is not None:
    value=exact_hex(call[field]);assert len(value)==roots[key]['bytes']
    state[key]=value;refreshes+=1
  before={k:state[k]for k in keys}
  for key in keys:
   assert exact_hex(row['buffers'][key]['before_hex'])==envelope(key,before[key])
   assert exact_hex(call['before'][key])==before[key]
  current,sample,work=(before[k]for k in keys)
  expected_return,expected_work,disposition,detail=adjusted_record_expected(current,sample,work)
  ACTIVITY['independent_record_arithmetic_checks']+=1
  assert type(row['return_code'])is int and 0<=row['return_code']<=MASK
  assert row['return_code']==call['expected_return']==expected_return
  assert call['disposition']==disposition
  mode=words(current,5)[1];assert type(call['mode'])is int and call['mode']==mode;modes[str(mode)]+=1
  dispositions[disposition]+=1
  expected_after={keys[0]:current,keys[1]:sample,keys[2]:expected_work}
  for key in keys:
   actual=exact_hex(row['buffers'][key]['after_hex'])
   assert actual==envelope(key,expected_after[key]),('full buffer mismatch',i,key)
   assert exact_hex(call['after'][key])==expected_after[key]
   state[key]=actual[64:-64]
  changed=expected_return!=0 and expected_work[168:192]!=work[144:168]
  assert type(call['expected_private_previous_advance_on_refusal'])is bool
  assert call['expected_private_previous_advance_on_refusal']==changed
  if expected_return!=0:assert expected_work[:168]==work[:168]
  if changed:private_advances+=1;assert disposition=='normalize_refused'
  if expected_return==0 and detail['original_sample_cpu_replaced']:sample_replacements+=1
  if history is not None:histories[history].append(dict(index=i,roots=keys,work_after=state[keys[2]]))
  assert row['source_check_before']==host['source_check']
  assert row['loaded_text_sha256_before']==text_sha and row['function_address']==loaded['function_address']
  for offset,phase in enumerate(('ATTEMPT','RETURN','RAW','VERIFIED')):
   j,_=journal[i*4+offset]
   if phase=='ATTEMPT':prefix['source_checks']+=1;prefix['attempts']+=1
   elif phase=='RETURN':prefix['returns']+=1
   elif phase=='RAW':prefix['raw_records']+=1
   else:
    prefix['source_checks']+=1;prefix['verified']+=1
    prefix['verified_successes'if expected_return==0 else'verified_refusals']+=1
    prefix['verified_dispositions'][disposition]+=1
   prefix.update(phase=phase,last_entry=i)
   want={'entry','phase','counters'}
   if phase in('RAW','VERIFIED'):want.add('raw_record_sha256');assert j['raw_record_sha256']==record_sha
   if phase=='VERIFIED':
    want.update(('source_check_after','loaded_text_sha256_after'))
    assert j['source_check_after']==host['source_check']and j['loaded_text_sha256_after']==text_sha
   assert set(j)==want and j['entry']==i and j['phase']==phase and j['counters']==prefix
   assert all(type(j['counters'][k])is int for k in('planned_entries','attempts','returns','raw_records',
    'verified','source_checks','verified_successes','verified_refusals','last_entry'))
  decisions.append(dict(index=i,label=call['label'],history=history,mode=mode,return_code=expected_return,
   disposition=disposition,roots=keys,raw_record_sha256=record_sha,
   expected_current_sha256=digest(current)['sha256'],expected_sample_sha256=digest(sample)['sha256'],
   previous_work_sha256=digest(work)['sha256'],expected_complete_work_sha256=digest(expected_work)['sha256'],
   public168_unchanged_on_refusal=(expected_work[:168]==work[:168])if expected_return else None,
   private_previous_advanced_on_refusal=changed,arithmetic=detail))
 for key in roots:
  assert exact_hex(final[key])==envelope(key,state[key])
  assert exact_hex(campaign['final_payloads'][key])==state[key]
 assert set(campaign['final_payloads'])==set(roots)
 totals=dict(entries=50,allocations=len(roots),root_uses=sum(uses.values()),reused_root_uses=sum(v-1 for v in uses.values()),
  chained_histories=len(histories),history_entries=sum(len(v)for v in histories.values()),
  continuous_work_reuses=continuity,input_refreshes=refreshes,
  successes=dispositions['success'],refusals=dispositions['cpu_refused']+dispositions['normalize_refused'],
  dispositions=dict(dispositions),private_advance_refusal_poststates=private_advances,mode_counts=dict(modes),
  journal_records=len(journal),entry_source_checks=prefix['source_checks'])
 assert totals==campaign['totals']==host['totals']
 assert totals['allocations']==99 and totals['root_uses']==150 and totals['reused_root_uses']==51
 assert totals['continuous_work_reuses']==17 and totals['input_refreshes']==34
 assert totals['dispositions']==dict(success=33,cpu_refused=7,normalize_refused=10)
 assert private_advances==10 and sample_replacements==33
 assert sorted(len(v)for v in histories.values())==[6,13]
 prefix['phase']='DONE'
 assert prefix==load(OBS/'counters.json')==host['actual_facts']==host['last_persisted_prefix']['counts']
 assert host['last_persisted_prefix']['state']=='LAST_PERSISTED_PREFIX'
 assert host['last_persisted_prefix']['subject_terminal_result']=='PASS'
 check_id(host['last_persisted_prefix']['original'])
 verify=dict(status='PASS',observed_entries=50,observed_successes=33,observed_refusals=17,
  observed_refusal_with_changed_staged_previous_and_preserved_public=10,observed_sample_cpu_replacements=33,
  continuous_work_reuses=17,input_refreshes=34,journal_records=200,full_original_buffers_and_canaries=True,
  all_expected_values_recomputed=True,full_current_and_saved_inputs=True,indirect_provider_entry_calls=None,
  indirect_provider_call_counts_measured=False)
 assert verify==host['verification']
 return dict(status='PASS',original_host_report=identity(OBS/'report.json'),totals=totals,
  actual_facts=prefix,verification=verify,complete_owned_allocation_intervals=allocation_rows,
  original_loaded_mapping=loaded,every_complete_record=decisions,
  current_and_sample_entirely_preserved_during_each_call=True,
  all_public_and_private_work_bytes_independently_recomputed=True,
  all_canaries_and_final_99_roots_equal=True,observed_live_buffers_not_reallocated=True,
  recorded_source_checks=100,recorded_whole_text_checks=100,
  host_actual_library_loads=1,original_indirect_provider_entry_calls=None,
  actual_provider_call_counts_not_inferred_from_model=True,
  no_machine_instruction_or_original_project_model_executed=True)


def audit_outer(build,host_outer,native,host,build_phases,host_phases,host_audit):
 for key in('build_original_report','after_verify_original_report'):
  check_id(build[key]);assert build[key]==identity(NATIVE/'report.json')
 assert build['original_native_report_unchanged']is True
 assert build['host_entries']==build['subject_component_entries']==build['direct_provider_entries']==0
 assert build['native_tool_activity_executed']is True
 assert build['old126_not_executed']and build['old_formatter_UNKNOWN_unchanged']and build['latest_owner_whole_tree_not_claimed']
 assert build['actual_graph']==dict(abi_records=8,exports=5,fixed_stack_bytes=65536,metadata_bytes=2656,
  objects=3,rel32=3,required_stack_bytes=23488)
 assert build['actual_input_counts']==dict(source_inputs=80,tool_sources=25)
 assert sum(name.startswith('tools/')for name in native['source_inputs'])==25
 assert build['completed_build_counts']==dict(completed_component_compiles=6,completed_component_source_pairs=3,export_count=5,object_count=3)
 for key in('host_original_report','after_saved_original_report'):
  check_id(host_outer[key]);assert host_outer[key]==identity(OBS/'report.json')
 check_id(host_outer['original_native_report'])
 assert host_outer['actual_facts']==host_audit['actual_facts']
 assert host_outer['expected_inventory']==host_audit['totals']
 assert host_outer['original_native_report_unchanged']and host_outer['old_UNKNOWN_records_unchanged']
 assert host_outer['actual_subject_entries']==50 and host_outer['host_runtime_qualified']
 assert host_outer['indirect_provider_entry_calls']is None and not host_outer['indirect_provider_call_counts_measured']
 for key in('actual_cputime_accounting_calls','actual_getrusage_calls','actual_wait4_calls',
  'additional_object_compiles','additional_prelink_gate_calls','direct_provider_entry_calls',
  'saved_phase_actual_subject_entries','saved_phase_subject_library_loads'):
  assert type(host_outer[key])is int and host_outer[key]==0
 for directory,outer,keys in((BUILD,build,('after_build_retention','after_verify_retention')),
                             (HOST,host_outer,('after_host_retention','after_saved_retention'))):
  for key in keys:check_id(outer[key])
  handoff=load(directory/'handoff.json')
  for value in handoff.values():
   if type(value)is dict and 'path'in value and 'sha256'in value:check_id(value)
 saved=host_phases['phases'][1]['stdout']
 assert saved['status']=='SAVED_VERIFIED'and saved['original_host_actual_entries']==50
 assert saved['original_actual_facts']==host_audit['actual_facts']and saved['verification']==host_audit['verification']
 assert saved['saved_phase_subject_entries']==saved['saved_phase_subject_library_loads']==saved['additional_object_compiles']==0
 assert saved['audit']==dict(mode='saved',readonly_decoder_processes=2,rejected_events=[],subject_library_loads=0)
 assert saved['indirect_provider_entry_calls']is None and not saved['indirect_provider_call_counts_measured']
 assert not saved['syscall_complete']and saved['full_linux_acceptance']=='HOLD'
 check_id(saved['original_host_report'])
 return dict(actual_build_report_unchanged=True,actual_host_report_unchanged_by_saved=True,
  original_build_elapsed_seconds=build['elapsed_seconds'],original_host_controller_elapsed_seconds=host_outer['elapsed_seconds'],
  original_saved_subject_entries=0,original_saved_subject_library_loads=0,
  original_host_subject_entries=50,original_indirect_provider_entry_calls=None,
  original_saved_receipt=saved,old_UNKNOWN_and_never_started_records_not_reclassified=True)

def main():
 started=time.monotonic();cpu=time.process_time();OUT.mkdir(parents=True,exist_ok=False)
 sys.addaudithook(audit_hook)
 report=dict(schema='heptakernel.adjusted-rusage-original-evidence-audit184.v1',
  status='IN_PROGRESS',passive_original_evidence_only=True,
  lease_parent_for_future_validation_only_publication='9e8704d480e217f8c1d24b369d7eefb0165e02b3',
  no_original_project_or_verifier_execution=True)
 code=1
 try:
  report['auditor']=identity(Path(__file__))
  report['original_archives']=audit_archives()
  build,bp,build_phases=audit_phases(BUILD,'BUILD_AND_ORIGINAL_NATIVE_REPORT_VERIFIED',['build','native-verify'])
  outer,hp,host_phases=audit_phases(HOST,'ORDINARY_HOST_AND_INDEPENDENT_SAVED_VERIFIED',['host','saved'])
  report['original_build_phases']=build_phases;report['original_host_phases']=host_phases
  native=load(NATIVE/'report.json');host=load(OBS/'report.json')
  report['source_and_original_input_audit']=audit_inputs(native,host,bp,hp)
  native_audit,shared=audit_native(native);report['native_object_and_link_audit']=native_audit
  host_audit=audit_host(native,host,shared);report['complete_host_record_audit']=host_audit
  report['outer_and_saved_receipts']=audit_outer(build,outer,native,host,build_phases,host_phases,host_audit)
  initial=dict(READ)
  for path,row in initial.items():
   again=read(path)
   assert {k:row[k]for k in('bytes','sha256','git_blob')}==digest(again)
  assert READ==initial and not DENIALS
  assert ACTIVITY['independent_record_arithmetic_checks']==50 and ACTIVITY['fresh_source_AST_parses']==5
  report['all_originals_unchanged_during_passive_audit']=True
  report['status']='ORIGINAL_ADJUSTED_RUSAGE_NATIVE_EVIDENCE_PASS';code=0
 except BaseException as error:
  report.update(status='FAIL',exception_type=type(error).__name__,exception=repr(error),traceback=traceback.format_exc())
 finally:
  report['activity']=dict(ACTIVITY)
  report['audit_rejected_events']=list(DENIALS)
  report['complete_read_originals']={path:row for path,row in sorted(READ.items())}
  report['read_original_count']=len(READ)
  report['retained_archive_original_paths']=len(SAVED)
  report['scope']=dict(whole_Linux_rewrite_closed=False,full_linux_acceptance='HOLD',
   real_task_sampling=False,actual_cputime_accounting=False,getrusage_syscall=False,
   wait4_syscall=False,intermediate_write_order_or_atomicity=False,fault_or_usercopy=False,
   instruction_stack_analyzer_reexecuted=False,compiled_instruction_execution=False,
   new_project_model_or_verifier_calls=0,new_native_entries=0,new_HIA_or_C_compiles=0,
   original_source_root_is_overlay_not_whole_commit=True,
   original_compiler_invocation_total_unmeasured=None,original_indirect_provider_entry_calls_unmeasured=None,
   arithmetic_predictions_are_not_additional_native_observations=True)
  report['elapsed_seconds']=time.monotonic()-started
  report['process_cpu_seconds']=time.process_time()-cpu
  final=new_json(OUT/'report.json',report)
  print(json.dumps(dict(status=report['status'],report=final,original_files=len(READ),
   native_entries=0,original_project_calls=0,record_checks=ACTIVITY['independent_record_arithmetic_checks'],
   elapsed_seconds=report['elapsed_seconds']),sort_keys=True))
 return code
if __name__=='__main__':raise SystemExit(main())

