#!/usr/bin/env python3
"""Read existing compile artifacts and AST only; never import or run their code."""
from pathlib import Path
import ast
import gzip
import hashlib
import json
import re
import stat
import struct

BASE=Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
RUN=BASE/'vm-expand-original-compile-01'
OUT=BASE/'vm-expand-compile-seal'
REPORT_BLOB='194784696809fa8ba7d2df13c9d4362c8e71cc69'
ADAPTER_BLOB='4c9c16caa292419779b567bfd588154a9f847b0d'
OBJECT_BLOB='8045167630280be8937181c37ae669a9b28f1a77'
SOURCE_BLOB='b21c2cdbc7211d5837d206454f5d8c11a96a2adf'
COMPILER_SHA='58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4'
EXPORT='native_linux_may_expand_vm'
EH=struct.Struct('<16sHHIQQQIHHHHHH')
SH=struct.Struct('<IIQQQQIIQQ')
SY=struct.Struct('<IBBHQQ')

def need(value,message):
 if not value:raise ValueError(message)

def identity(raw):
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
  git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())

def assignments(tree):
 return {n.targets[0].id:n.value for n in tree.body if isinstance(n,ast.Assign)
         and len(n.targets)==1 and isinstance(n.targets[0],ast.Name)}

def definitions(raw):
 return {n.name:n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef)}

def node_selection(raw,function_names,constant_names):
 tree=ast.parse(raw);selected=[];seen=set();constants=set()
 for node in tree.body:
  if isinstance(node,ast.FunctionDef) and node.name in function_names:
   need(not node.decorator_list,'no function decorators')
   for default in list(node.args.defaults)+[x for x in node.args.kw_defaults if x is not None]:
    need(isinstance(default,ast.Constant),'only inert function defaults')
   selected.append(node);seen.add(node.name)
  elif (isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name)
        and node.targets[0].id in constant_names):
   if isinstance(node.value,ast.Call):
    need(ast.unparse(node.value.func)=='struct.Struct' and len(node.value.args)==1
         and isinstance(node.value.args[0],ast.Constant) and not node.value.keywords,'only pure struct format setup')
   else:ast.literal_eval(node.value)
   selected.append(node);constants.add(node.targets[0].id)
 need(seen==set(function_names) and constants==set(constant_names),'exact selected AST inventory')
 rows={}
 for n in selected:
  name=n.name if isinstance(n,ast.FunctionDef) else n.targets[0].id
  rows[name]=identity(ast.dump(n,include_attributes=False).encode())
 return rows

def main():
 original={};observed={}
 def take(path,expected=None):
  path=Path(path);need(path.is_file() and not path.is_symlink(),'regular input '+str(path))
  raw=path.read_bytes();row=identity(raw)
  if expected is not None:need(row=={k:expected[k] for k in row},'exact input '+str(path))
  original[str(path)]=raw;observed[str(path)]=row
  return raw
 own=take(Path(__file__))
 raw_report=take(RUN/'report.json');need(identity(raw_report)['git_blob']==REPORT_BLOB,'fixed raw report')
 report=json.loads(raw_report)
 need(report['schema']=='heptakernel.linux-may-expand-vm-original-objects.v1' and report['status']=='PASS',
      'completed original compile receipt')
 need(report['actual_original_compiler_calls']==2 and report['complete_outputs_identical'] is True,
      'two observed complete compiler outputs')
 for key in ['all_inputs_reread','ordinary_metadata_complete_readback','original_command_streams_reread_unchanged']:
  need(report[key] is True,'original successful readback '+key)
 need(report['scope']==dict(full_linux_acceptance='HOLD',guest_executions=0,library_loads=0,linker_calls=0,
      native_prelink_entries=0,provider_entries=0,runtime_activation=False,source_model_entries=0,subject_entries=0),
      'compile-only scope retained')
 artifacts={}
 for name,row in report['artifacts'].items():
  need(not name.startswith('/') and '..' not in Path(name).parts,'artifact path')
  path=RUN/name;artifacts[name]=take(path,row)
  need(stat.S_IMODE(path.stat().st_mode)==row['mode'],'original artifact mode')
 need(len(artifacts)==15,'all fifteen output artifacts')
 need({p.relative_to(RUN).as_posix() for p in RUN.rglob('*') if p.is_file()}==set(artifacts)|{'report.json'},
      'complete original output directory membership')
 need(not any(p.is_symlink() for p in RUN.rglob('*')),'no original output symlinks')
 for path,row in report['inputs'].items():take(path,row)
 compiler_root=Path(report['original_toolchain_root']);toolchain={}
 for name,row in report['original_toolchain_files'].items():toolchain[name]=take(compiler_root/name,row)
 need(len(toolchain)==report['original_toolchain_files_reread']==43,'complete released toolchain 43 members')
 need({p.relative_to(compiler_root).as_posix() for p in compiler_root.rglob('*') if p.is_file()}==set(toolchain)
      and not any(p.is_symlink() for p in compiler_root.rglob('*')),'exact toolchain directory membership')
 prior=json.loads(artifacts['inputs/original-views-receipt.json'])
 need(prior['status']=='PASS' and prior['native_compilations']==2,'prior fixed qualification receipt')
 need(set(prior['compiler_inputs'])==set(toolchain),'prior complete inventory agreement')
 for name,raw in toolchain.items():
  need(identity(raw)=={k:prior['compiler_inputs'][name][k] for k in identity(raw)},'prior original compiler member '+name)
 lock=json.loads(toolchain['inputs/compatibility/hia-link-views-toolchain-lock.json'])
 release=json.loads(toolchain['report.json'])
 need(release['status']=='PASS' and release['native_successor_rebuilds']==3
      and release['all_four_native_executables_byte_identical'] is True
      and release['source_and_producer_reread_unchanged'] is True,'release qualification')
 need(lock['compiler_sha256']==release['compiler_sha256']==COMPILER_SHA
      and release['producer_sha256']==lock['native_producer_sha256'],'original producer and lock')
 for name in ['compiler-seed','compiler','compiler-rebuilt-1','compiler-rebuilt-2']:
  need(identity(toolchain[name])==report['original_compiler'] and len(toolchain[name])==810457
       and hashlib.sha256(toolchain[name]).hexdigest()==COMPILER_SHA,'four complete unchanged native compiler bytes')
 need(artifacts['inputs/original-compiler']==toolchain['compiler-rebuilt-2'],'actually invoked compiler snapshot')
 seed=toolchain['candidate/candidate-seed.hepta'];successor=toolchain['candidate/candidate-self.hepta']
 need(identity(seed)['sha256']==lock['seed_source_sha256']==release['seed_source_sha256']
      and identity(successor)['sha256']==lock['compiler_source_sha256']==release['compiler_source_sha256'],
      'original compiler source identities')
 left=seed.split(b'\n',1);right=successor.split(b'\n',1)
 need(left[1]==right[1] and left[0].decode()==lock['native_producer_input_header']
      and right[0].decode()==lock['self_rebuild_input_header'],'entire compiler body and headers')
 adapter=artifacts['inputs/adapter.py'];need(identity(adapter)['git_blob']==ADAPTER_BLOB,'exact observer source')
 adapter_tree=ast.parse(adapter);ac=assignments(adapter_tree);af=definitions(adapter)
 base=artifacts['inputs/base-adapter.py'];frame=artifacts['inputs/frame-functions.py']
 need(identity(base)['sha256']==ast.literal_eval(ac['BASE_ADAPTER_SHA']),'same base bytes before AST selection')
 bc=assignments(ast.parse(base));bf=definitions(base)
 need(identity(frame)['sha256']==ast.literal_eval(bc['FRAME_ADAPTER_SHA']),'same frame observer bytes')
 base_names={'need','identity','read','save','json_bytes','frame_functions','views_inventory','inventory'}
 base_constants={'VIEWS_SHA','VIEWS_BYTES','OWNER_ORIGINAL_REPORT_SHA','FRAME_ADAPTER_SHA'}
 frame_names={'need','identity','fixed','canonical','write_new','verify_toolchain','pure_observer',
              'source_signatures','canonical_object','compiler_call'}
 frame_constants={'PROFILES','SCALAR_SHA','ELF_HEADER','SECTION','SYMBOL','TYPE_IDS','EFFECT_BITS'}
 local_assign={n.targets[0].id:n.value for n in af['extracted_helpers'].body if isinstance(n,ast.Assign)
               and len(n.targets)==1 and isinstance(n.targets[0],ast.Name)}
 need(ast.literal_eval(local_assign['names'])==base_names and ast.literal_eval(local_assign['constants'])==base_constants,
      'exact 8 helper functions and 4 constants selected')
 local_assign={n.targets[0].id:n.value for n in bf['frame_functions'].body if isinstance(n,ast.Assign)
               and len(n.targets)==1 and isinstance(n.targets[0],ast.Name)}
 need(ast.literal_eval(local_assign['names'])==frame_names and ast.literal_eval(local_assign['constants'])==frame_constants,
      'exact 10 complete frame definitions and 7 constants selected')
 selection=dict(base=node_selection(base,base_names,base_constants),frame=node_selection(frame,frame_names,frame_constants))
 need(ast.literal_eval(bc['VIEWS_SHA'])==COMPILER_SHA and ast.literal_eval(bc['VIEWS_BYTES'])==810457
      and ast.literal_eval(bc['OWNER_ORIGINAL_REPORT_SHA'])==identity(artifacts['inputs/original-views-receipt.json'])['sha256'],
      'unchanged producer/qualification constants')
 helper_calls=[ast.unparse(n.func) for n in ast.walk(af['main']) if isinstance(n,ast.Call)]
 need(helper_calls.count("helper['compiler_call']")==2
      and helper_calls.count("helper['canonical_object']")==1
      and helper_calls.count("helper['source_signatures']")==1,'only expected observer/helper calls')
 need(not any(x in helper_calls for x in ['subprocess.run','subprocess.Popen','ctypes.CDLL'])
      and "helper['pure_observer']" not in helper_calls and "helper['verify_toolchain']" not in helper_calls,
      'no additional direct execution/import or unused observer invocation')
 main_text=ast.get_source_segment(adapter.decode(),af['main'])
 need("sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode" in main_text
      and "not sys.flags.optimize and __debug__" in main_text,'fixed isolated unoptimized launcher contract')
 need(main_text.index("(output / 'report.json').unlink(missing_ok=True)")<main_text.index("report['inventory_error_type']"),
      'failed PASS cleanup before secondary failure handling')
 try_node=next(n for n in af['main'].body if isinstance(n,ast.Try))
 need(any(isinstance(n,ast.Expr) and isinstance(n.value,ast.Call) and ast.unparse(n.value.func)=='save'
          for n in try_node.body),'final report save/readback inside protected success body')
 save_text=ast.get_source_segment(base.decode(),bf['save'])
 need("path.open('xb')" in save_text and 'path.chmod(mode)' in save_text and 'path.read_bytes() == raw' in save_text,
      'exclusive exact original report write/readback')
 ff=definitions(frame);cc=ast.get_source_segment(frame.decode(),ff['compiler_call'])
 need(cc.count('subprocess.Popen(')==1 and 'process.communicate(source, timeout=120)' in cc
      and 'process.kill()' in cc and 'process.wait()' in cc
      and 'env=row["environment"]' in cc and 'close_fds=True' in cc,
      'sole process path feeds source to fixed compiler with empty PATH')
 source=artifacts['inputs/source.hepta'];abi=json.loads(artifacts['inputs/source-abi.json'])
 proof=json.loads(artifacts['inputs/source-proof.json']);model=json.loads(artifacts['inputs/source-model.json'])
 review=json.loads(artifacts['inputs/source-review.json'])
 need(identity(source)==report['source'] and identity(source)['git_blob']==SOURCE_BLOB,'same complete original source')
 for name,key in [('source.hepta','SOURCE_SHA'),('source-abi.json','ABI_SHA'),('source-proof.json','PROOF_SHA'),
                  ('source-review.json','REVIEW_SHA'),('source-model.json','MODEL_SHA')]:
  need(identity(artifacts['inputs/'+name])['sha256']==ast.literal_eval(ac[key]),'fixed observer input '+key)
 need(review['status']=='STATIC_SOURCE_AND_SAVED_TRACE_REVIEW_PASS' and review['blocking_findings']==[]
      and review['cases_read']==2444 and model['source_model_calls']==2444 and model['status']=='PASS'
      and model['source']==identity(source) and model['byte_stores']==0,'separate previously reviewed source-model attribution')
 need(proof['source']==identity(source) and proof['reader_inverse_rename_complete_equal'] is True
      and proof['compiler_rules_modified'] is False and proof['source_model_replaced_or_modified'] is False,'original source lineage')
 need(abi['source_sha256']==identity(source)['sha256'] and abi['export']==EXPORT and abi['parameters']==['readbuf']
      and abi['result']=='u32' and abi['effects']==['read','trap'] and abi['root_bytes']==[64]
      and abi['machine_argument_words']==2 and abi['imports']==[] and abi['stores']==0,'source ABI')
 lines=source.decode().splitlines()
 need(lines[:2]==['hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf','exports('+EXPORT+')'],
      'fixed source profile/export')
 need(len(re.findall(rb'(?m)^fn ',source))==2 and len(re.findall(rb'(?m)^block ',source))==14
      and len(re.findall(rb'\bcall\(',source))==8,'original source independent structural count')
 need(b'fn '+EXPORT.encode()+b'(observation:readbuf) -> (u32) effects(read,trap)' in source
      and b'buffer.store' not in source and b'import ' not in source,'readonly public signature')
 need(report['expected_signatures']=={'exports':{EXPORT:[[6],3,10,0]},'imports':{}},'reported signature')
 commands=report['commands'];need(len(commands)==2,'exact two command records')
 for index,command in enumerate(commands,1):
  need(command['argv']==[str(RUN/'inputs/original-compiler')] and command['cwd']==str(RUN)
       and command['environment']=={'LC_ALL':'C','PATH':''} and command['stdin']==identity(source)
       and command['started'] is True and command['exit_code']==0 and command['timeout_seconds']==120
       and command['label']=='compile-'+str(index),'original exact invocation ledger')
  for stream in ['stdout','stderr']:
   need(command[stream]==identity(artifacts[command['label']+'.'+stream]),'complete original command stream')
  need(artifacts[command['label']+'.stderr']==b'','empty compiler error stream')
 obj=artifacts['original.o']
 need(obj==artifacts['compile-1.stdout']==artifacts['compile-2.stdout'] and identity(obj)==report['object']
      and identity(obj)['git_blob']==OBJECT_BLOB and len(obj)==4448,'entire equal original object outputs')
 head=EH.unpack_from(obj);need(head[:4]==(b'\x7fELF\x02\x01\x01'+bytes(9),1,62,1),'ELF64 little-endian x86 relocatable')
 need(head[4:]==(0,0,3936,0,64,0,0,64,8,4),'zero entry/phdrs and exact eight-section table')
 sections=[SH.unpack_from(obj,head[6]+i*64) for i in range(8)]
 expected_sections=[(0,)*10,(1,1,6,0,64,3339,0,0,16,0),(7,2,0,0,3408,72,3,2,8,24),
  (15,3,0,0,3480,28,0,0,1,0),(23,3,0,0,3508,69,0,0,1,0),
  (33,1,0,0,3577,0,0,0,1,0),(49,4,0,0,3584,0,2,1,8,24),(60,1,0,0,3584,352,0,0,8,0)]
 need(sections==expected_sections and len(obj)==head[6]+512,'all section fields and EOF')
 text=obj[64:3403];names=b'\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0'
 strings=b'\0'+EXPORT.encode()+b'\0'
 symbols=bytes(24)+SY.pack(0,3,0,1,0,0)+SY.pack(1,18,0,1,3278,61)
 need(3278+61==len(text),'single exported wrapper ends at text tail')
 metadata=(b'HIALVW01'+struct.pack('<3Q',1,1,320)+struct.pack('<5Q',2,len(EXPORT),1,3,10)
           +struct.pack('<16Q',6,*([0]*15))+EXPORT.encode().ljust(128,b'\0')+struct.pack('<3Q',2,0,1))
 need(len(metadata)==352,'complete ABI fixed extent')
 reconstructed=(EH.pack(*head)+text+bytes(5)+symbols+strings+names+bytes(7)+metadata
                +b''.join(SH.pack(*row) for row in expected_sections))
 need(reconstructed==obj,'all 4448 object bytes reconstructed including padding/symbols/metadata')
 layout=report['canonical_layout']
 need(layout==dict(complete_canonical_layout_checked=True,complete_metadata_checked=True,
      export_spans=[dict(bytes=61,name=EXPORT,offset=3278)],metadata=identity(metadata),text=identity(text)),
      'full canonical observation receipt independently recomputed')
 need(len(sections)==8 and sections[6][5]==0 and all(row[1] not in [6,11] for row in sections)
      and sections[5][2]==0,'zero relocations/dynamic hooks and nonexecutable stack note')
 need(all(stat.S_IMODE((RUN/n).stat().st_mode)==0o600 for n in ['original.o','compile-1.stdout','compile-2.stdout']),
      'original emitted subjects nonexecutable')
 # Read the full existing trace as data only, without invoking either source oracle or interpreter.
 model_root=BASE/'vm-expand-source-work/model-01'
 for name,row in model['artifacts'].items():take(model_root/name,row)
 compressed=take(model_root/'cases.jsonl.gz',model['trace']['compressed']);decoded=gzip.decompress(compressed)
 need(len(decoded)==model['trace']['decoded_bytes'] and hashlib.sha256(decoded).hexdigest()==model['trace']['decoded_sha256']
      and len(decoded.splitlines())==2444,'full retained prior model trace bytes/count (no semantic rerun)')
 result=dict(schema='heptakernel.linux-may-expand-vm-independent-original-compile-review.v1',
  status='STATIC_SOURCE_AND_ORIGINAL_OBJECT_REVIEW_PASS',blocking_findings=[],reviewer=identity(own),
  original_report=identity(raw_report),observer=identity(adapter),source=identity(source),object=identity(obj),
  artifact_count=15,original_run_files=16,toolchain_member_count=43,input_count=len(report['inputs']),
  exact_original_commands=commands,original_compiler=report['original_compiler'],
  original_compiler_invocations=2,reviewer_compiler_invocations=0,whole_compiler_outputs_identical=True,
  complete_ELF_byte_reconstruction=True,header=list(head[1:]),sections=[list(x) for x in sections],
  whole_text=identity(text),whole_metadata=identity(metadata),exports=[dict(name=EXPORT,value=3278,bytes=61)],
  ABI=dict(magic='HIALVW01',version=1,records=1,stride=320,kind=2,arity=1,parameters=[6],result=3,
           effects=10,symbol_index=2,external_call_sites=0,contract=1,machine_argument_words=2),
  relocations=0,undefined_symbols=0,weak_symbols=0,dynamic_sections=0,program_headers=0,entry=0,
  original_objects_mode='0600',original_compiler_copy_mode='0500',
  verified_AST_selections=selection,AST_nodes_executed_by_reviewer=0,whole_original_helper_sources_bound=True,
  observer_final_input_and_snapshot_and_stream_readbacks_verified=True,
  observer_failure_receipt_cleanup_reviewed=True,
  previous_source_and_trace_review=identity(artifacts['inputs/source-review.json']),
  previous_model=identity(artifacts['inputs/source-model.json']),previous_model_calls=2444,
  previous_trace_full_gzip_and_decoded_bytes_reread=True,previous_trace_semantics_not_reexecuted=True,
  final_full_file_readback_count=len(observed),file_inventory=observed,
  scope=dict(compiler_calls_by_reviewer=0,linker_calls=0,source_model_entries=0,subject_entries=0,
   library_loads=0,native_prelink_entries=0,provider_entries=0,guest_executions=0,
   machine_instruction_semantics_proved=False,actual_task_or_MM_authority_proved=False,
   real_vm_mapping_or_limit_update=False,runtime_activation=False,full_linux_acceptance='HOLD'))
 def reread():
  for path,raw in original.items():need(Path(path).read_bytes()==raw,'complete final original bytes '+path)
  need({p.relative_to(RUN).as_posix() for p in RUN.rglob('*') if p.is_file()}==set(artifacts)|{'report.json'},
       'final output membership')
  need({p.relative_to(compiler_root).as_posix() for p in compiler_root.rglob('*') if p.is_file()}==set(toolchain),
       'final compiler membership')
 reread();dest=OUT/'independent-review.json';created=False
 try:
  data=(json.dumps(result,indent=2,sort_keys=True)+'\n').encode()
  with dest.open('xb') as f:created=True;f.write(data)
  dest.chmod(0o600);need(dest.read_bytes()==data,'review receipt exact bytes');reread()
 except BaseException:
  if created:dest.unlink(missing_ok=True)
  raise
 print(json.dumps(dict(status=result['status'],review=identity(data),files=len(observed),object=identity(obj),
                       original_compiler_calls=2,additional_compiler_calls=0,subject_entries=0)))

if __name__=='__main__':main()
