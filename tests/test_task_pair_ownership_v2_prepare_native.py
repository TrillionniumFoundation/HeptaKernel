#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify a four-object ordinary candidate graph with unchanged admission."""
from __future__ import annotations
import argparse,ctypes,json,os,re,shutil,struct,subprocess,sys,zlib
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_task_pair_ownership_v2_prepare as author
import task_pair_ownership_v2_prepare_cases as model
import test_task_pair_image_plan_v1_native as support
sha,identity=support.sha,support.identity
SCHEMA='heptakernel.task-pair-ownership-v2-prepare-native.v1'
GUARD=64;MASK=(1<<64)-1
COMPACT_SHA='cb51f78aa2ca0de5da8a413052610da94ba8a16c454991aaf6415c56657b2f1f'
ROLES=('creator','pair','discover','pages')
EXPORTS=(author.EXPORT,*author.IMPORTS,'native_disk_init_pmm_discover','native_disk_init_pmm_pages')
PINS={'pair':'a4b646a5182111025971418fed389b73f3690650a73ce82e47709776c2123174',
 'discover':'bc3b888499baf36a8b9649594e2ef9858264ff88521c235d50400444ea247f3d',
 'pages':'e302b7c3687e6e12a050c02193689c1899ce2af2e7cccf0f29883ccf8cb8a3d7'}
def write(path,value):Path(path).write_bytes(author.encoded(value))
def blob(output,raw):
 digest=sha(raw);packed=zlib.compress(raw,9);path=output/'blobs'/(digest+'.z')
 if path.exists():assert path.read_bytes()==packed
 else:path.write_bytes(packed)
 return dict(path=str(path),bytes=len(raw),sha256=digest,stored_bytes=len(packed),stored_sha256=sha(packed),codec='zlib')
def checked(row):
 packed=Path(row['path']).read_bytes();assert row['codec']=='zlib'
 assert len(packed)==row['stored_bytes'] and sha(packed)==row['stored_sha256'] and 0<=row['bytes']<=1048576
 decoder=zlib.decompressobj();raw=decoder.decompress(packed,row['bytes']+1)
 assert decoder.eof and not decoder.unconsumed_tail and not decoder.unused_data
 assert len(raw)==row['bytes'] and sha(raw)==row['sha256'];return raw
def journal(output,row):
 with (output/'execution.jsonl').open('a') as log:
  log.write(json.dumps(row,sort_keys=True)+'\n');log.flush();os.fsync(log.fileno())
def guard(raw,index):
 value=bytes([0x41+index])*GUARD+raw+bytes([0xb7-index])*GUARD
 allocation=ctypes.create_string_buffer(value,len(value));return allocation,ctypes.addressof(allocation)+GUARD

def inspect(library,objects,gate,stack):
 final=gate.elf(Path(library).read_bytes());text=final['sections']['.text'];bindings={};metadata=[];spans=[]
 assert not any(row['name'] and row['section']==0 for row in final['records'])
 assert not any(row['size'] for row in final['sections'].values() if row['type'] in (4,9))
 actual_exports={name for name,row in final['symbols'].items() if row['info']==18 and row['section']==text['index']}
 assert actual_exports==set(EXPORTS)
 expected_exports=((author.EXPORT,),author.IMPORTS,(EXPORTS[3],),(EXPORTS[4],))
 expected_imports=(author.IMPORTS,EXPORTS[3:],(),())
 for role,names,imports in zip(ROLES,expected_exports,expected_imports,strict=True):
  raw=support.checked(objects[role]);original=gate.elf(raw);section=original['sections']['.text']
  exports={name:row for name,row in original['symbols'].items() if row['info']==18 and row['section']==section['index']}
  assert set(exports)==set(names)
  assert {row['name'] for row in original['records'] if row['name'] and row['section']==0}==set(imports)
  if role!='creator':assert sha(raw)==PINS[role]
  bases={final['symbols'][name]['value']-row['value'] for name,row in exports.items()};assert len(bases)==1
  base=bases.pop();expected=bytearray(section['data']);calls=[]
  relocations=original['sections'].get('.rela.text',dict(data=b'',size=0));assert relocations['size']==24*len(imports)
  for at in range(0,relocations['size'],24):
   offset,info,addend=struct.unpack_from('<QQq',relocations['data'],at)
   assert info&0xffffffff==4 and addend==-4 and expected[offset-1]==0xe8 and expected[offset:offset+4]==bytes(4)
   name=original['records'][info>>32]['name'];assert name in imports
   target=final['symbols'][name]['value'];delta=target+addend-base-offset
   assert -(1<<31)<=delta<1<<31;struct.pack_into('<i',expected,offset,delta)
   calls.append(dict(offset=offset,target=name,address=target,displacement=delta))
  assert {row['target'] for row in calls}==set(imports)
  offset=base-text['address'];assert 0<=offset<=text['size']-len(expected)
  assert text['data'][offset:offset+len(expected)]==expected
  spans.append((offset,offset+len(expected)));metadata.append((base,original['sections']['.hia.abi']['data']))
  bindings[role]=dict(object=objects[role],text_base=base,text_bytes=len(expected),original_text_sha256=sha(section['data']),linked_text_sha256=sha(expected),relocations=calls)
 spans.sort();assert spans[0][0]==0 and spans[-1][1]==text['size']
 nops=[bytes.fromhex(value) for value in ('662e0f1f840000000000','660f1f840000000000','0f1f840000000000','0f1f8000000000','660f1f440000','0f1f440000','0f1f4000','0f1f00','6690','90')]
 for a,b in zip(spans,spans[1:]):
  assert a[1]<=b[0];padding=text['data'][a[1]:b[0]]
  while padding:
   matches=[nop for nop in nops if padding.startswith(nop)];assert matches
   padding=padding[len(matches[0]):]
 assert final['sections']['.hia.abi']['data']==b''.join(data for _,data in sorted(metadata))
 return final,bindings

def measured(parsed,stack):
 text=parsed['sections']['.text'];decoder=Path(shutil.which('objdump')).resolve()
 instructions=stack.decode(text['data'],text['address'],decoder)
 forbidden={'rdmsr','wrmsr','swapgs','syscall','sysret','sysretq','iret','iretq','cli','sti','hlt','in','out','invlpg','lidt','lgdt','ltr','wrfsbase','wrgsbase','rdfsbase','rdgsbase','int','int3','int1','vmmcall','vmcall'}
 for instruction in instructions.values():
  assert instruction.operation not in forbidden
  assert not re.search(r'\b(?:cs|ds|es|fs|gs|ss|cr[0-9]|dr[0-9])\b',instruction.operands)
 policy=stack.load_policy();assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
 symbols={n:r['value'] for n,r in parsed['symbols'].items()}
 analyzer=stack.Analyzer(instructions,[(text['address'],text['address']+text['size'])],symbols,-1,65536)
 bound=analyzer.function(symbols[author.EXPORT]);assert bound['return_sites']>0 and not analyzer.handoff_sites
 required=3*(bound['bytes']+8)+4096;assert required<=65536,required
 return dict(bytes=bound['bytes'],required=required,capacity=65536,multiplier=3,reserve=4096,chain=bound['chain'],
  reachable_functions=len(analyzer.functions),checker=identity(stack.__file__),policy=identity(stack.POLICY),decoder=identity(decoder),full_boot_stack_qualified=False)

def provider_inputs(path):
 receipt=identity(path);assert receipt['sha256']=='6116b8fa84d50962808177f008ac1212876f8575cf2d11a377ec032d6ef1d854'
 report=json.loads(Path(path).read_bytes());objects={}
 for role in ROLES[1:]:
  original=report['objects'][role];row=identity(original['path']);assert row['sha256']==original['object_sha256']==PINS[role]
  objects[role]=row
 return receipt,objects

def release_binding(compiler,providers_report):
 import bootstrap_hia_compact as compact
 reference=json.loads(support.checked(providers_report))['compact_release_reference']
 actual=identity(compiler);assert actual==reference['compiler'] and actual['sha256']==COMPACT_SHA and actual['bytes']==867375
 assert reference['exact_released_binary'] and reference['historic_subject_calls_added']==reference['historic_compiler_entry_calls_added']==0
 lock=json.loads(support.checked(reference['release_lock']))
 assert reference['release_lock']['sha256']=='7bf317594c28c466d557713f909d3428eee7b74e1bba3b562f3edc1f3c61b6ac'
 record=json.loads(support.checked(reference['release_report']))
 assert record['schema']=='heptakernel.hia-compact-bootstrap.v1' and record['status']=='PASS' and record['released'] is True
 assert record['compiler_sha256']==lock['compiler_sha256']==COMPACT_SHA and lock['profile']==author.PROFILE
 assert record['source_inputs_sha256']==compact.identity_digest(record['source_inputs'])==lock['source_inputs_sha256']==reference['frozen_source_map_sha256']
 assert len(record['source_inputs'])==53 and record['native_successor_rebuilds']==3 and record['all_four_native_executables_byte_identical'] is True
 summary=compact.qualification_summary(record['qualification']);assert summary==lock['qualification']
 assert compact.identity_digest(summary)==record['qualification_sha256']==reference['qualification_sha256']
 return dict(reference,checked_again_without_new_native_or_compiler_calls=True,checker=identity(compact.__file__))

def build(output,source,compiler,core,providers,gate,stack,stem):
 from hia_link_views_support import abi_records
 obj,compilation=support.compile_twice(output,source,compiler,stem)
 fields=('name','kind','parameters','result','effects','register_words','calls','contract')
 records=abi_records(obj)
 assert [[r[k] for k in fields] for r in records]==[
  [author.EXPORT,2,[6,7,7],1,14,6,0,1],
  [author.IMPORTS[0],1,[6,7,7],1,14,6,1,1],
  [author.IMPORTS[1],1,[6,6,7],1,14,6,1,1]]
 objects=dict(creator=identity(obj),**providers);library=output/(stem+'.so')
 with gate.admitted_objects(output/(stem+'-admission'),[objects[r]['path'] for r in ROLES],[objects[r]['sha256'] for r in ROLES],core) as admitted:
  argv=[shutil.which('ld'),'-shared','-Bsymbolic','--no-undefined','-z','noexecstack','-o',str(library),*map(str,admitted['paths'])]
  process=subprocess.run(argv,capture_output=True,pass_fds=admitted['descriptors'],timeout=60)
  (output/(stem+'.link.stdout')).write_bytes(process.stdout);(output/(stem+'.link.stderr')).write_bytes(process.stderr)
  assert process.returncode==0 and not process.stderr
  assert (admitted['inventory']['objects'],admitted['inventory']['records'],admitted['inventory']['calls'])==(4,9,4)
  linking=dict(arguments=argv,returncode=process.returncode,gate=admitted['gate'],inventory=admitted['inventory'])
  write(output/(stem+'.linking.json'),linking)
 parsed,binding=inspect(library,objects,gate,stack)
 return dict(source=identity(output/(stem+'.hepta')),objects=objects,library=identity(library),compilation=compilation,
  linking=linking,binding=binding,stack=measured(parsed,stack),abi=records),parsed

def load(library,parsed):
 lib=ctypes.CDLL(str(library));fn=getattr(lib,author.EXPORT);fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;fn.restype=ctypes.c_uint64
 text=parsed['sections']['.text'];address=ctypes.cast(fn,ctypes.c_void_p).value-parsed['symbols'][author.EXPORT]['value']+text['address']
 observed=ctypes.string_at(address,text['size']);assert observed==text['data'];return lib,fn,address,observed

def verify_row(row,control=False):
 before=[checked(r) for r in row['before']];after=[checked(r) for r in row['after']]
 assert list(map(len,before))==list(map(len,after))==[n+2*GUARD for n in model.LENGTHS]
 roots=tuple(b[GUARD:-GUARD] for b in before);status,expected=model.reference(*roots,row['lengths'])
 assert row['actual_u64']==(status&MASK) and row['expected_signed']==status and row['control']==control
 spans=[(p-GUARD,p+len(b)-GUARD) for p,b in zip(row['pointers'],before,strict=True)]
 for i,(low,high) in enumerate(spans):
  assert 0<low<high<=1<<64 and all(high<=lo or hi<=low for lo,hi in spans[:i])
 for i,(old,new) in enumerate(zip(before,after,strict=True)):
  assert old[:GUARD]==new[:GUARD]==bytes([0x41+i])*GUARD
  assert old[-GUARD:]==new[-GUARD:]==bytes([0xb7-i])*GUARD
 observed=tuple(b[GUARD:-GUARD] for b in after);assert observed[0]==roots[0]
 assert (observed!=expected) if control else (observed==expected)
 if not control and status==0:model.check_candidate(roots[0],observed[2])
 return roots,status,observed

def call_case(output,fn,label,roots,lengths,*,buffers=None,control=False):
 if buffers is None:buffers=[guard(raw,i) for i,raw in enumerate(roots)]
 before=[bytes(allocation) for allocation,_ in buffers]
 assert tuple(b[GUARD:-GUARD] for b in before)==roots
 spans=[(p-GUARD,p+len(b)-GUARD) for (_,p),b in zip(buffers,before,strict=True)]
 for i,(low,high) in enumerate(spans):assert 0<low<high<=1<<64 and all(high<=lo or hi<=low for lo,hi in spans[:i])
 wanted,_=model.reference(*roots,lengths)
 row=dict(label=label,lengths=list(lengths),pointers=[p for _,p in buffers],before=[blob(output,b) for b in before],control=control)
 journal(output,dict(event='ENTER',**row))
 arguments=[value for (_,pointer),length in zip(buffers,lengths,strict=True) for value in (pointer,length)]
 actual=fn(*arguments)
 row.update(actual_u64=actual,expected_signed=wanted,after=[blob(output,bytes(allocation)) for allocation,_ in buffers])
 journal(output,dict(event='RETURN',**row));verify_row(row,control);return row,buffers

def mutations(source):
 needle=b'block initialize(b1:readbuf,w1:mutbuf,o1:mutbuf)\n'
 assert source.count(needle)==1
 early=b'  ma:usize = const() {"value":0}\n  mv:u8 = const() {"value":85}\n  _ = buffer.store(o1,ma,mv)\n'
 yield 'owner-before-init-refusal',source.replace(needle,needle+early)
 needle=b'  _ = buffer.store(output2,index2,value)\n';assert source.count(needle)==1
 skipped=b'''fn ov2_skip_opaque(target:mutbuf,at:usize,value:u8) -> (u64) effects(write,trap) entry(start)
block start(target:mutbuf,at:usize,value:u8)
  skip:usize = const() {"value":16639}
  omitted:bool = compare.eq(at,skip)
  branch omitted done() write(target,at,value)
block write(root:mutbuf,index:usize,byte:u8)
  _ = buffer.store(root,index,byte)
  jump done()
block done()
  result:u64 = const() {"value":0}
  ret(result)
end
'''
 replacement=b'  skipped:u64 = call(output2,index2,value) {"function":"ov2_skip_opaque"}\n'
 yield 'omit-opaque-boot-byte',source.replace(needle,replacement)+skipped

def mutation_cases():
 rows=list(model.cases());return (next(row for row in rows if row[0]=='capacity-1-5'),next(row for row in rows if row[0]=='opaque-boot-bytes'))

def source_inputs(support_root,gate,stack):
 paths={Path(__file__).resolve(),author.SOURCE,author.ABI,author.PAIR_SOURCE,gate.SOURCE,gate.LOCK,stack.POLICY}
 bases=(ROOT,Path(support_root).resolve())
 for module in tuple(sys.modules.values()):
  name=getattr(module,'__file__',None)
  if name:
   path=Path(name).resolve()
   if path.is_file() and any(path.is_relative_to(base) for base in bases):paths.add(path)
 return [identity(path) for path in sorted(paths)]

def verify(report):
 assert report['schema']==SCHEMA and report['status']=='PASS'
 assert report['source_inputs_before']==report['source_inputs_after']
 for row in report['source_inputs_before']+report['artifacts']:support.checked(row)
 assert sha(support.checked(report['compiler']))==COMPACT_SHA
 assert sha(support.checked(report['core_compiler']))==support.CORE_SHA
 assert author.SOURCE.read_bytes()==author.compose() and author.ABI.read_bytes()==author.encoded(author.contract())
 receipt,providers=provider_inputs(report['providers_report']['path']);assert receipt==report['providers_report'] and providers==report['providers']
 gate,stack=support.helpers(report['support_root'])
 assert report['compact_release_reference']==release_binding(report['compiler']['path'],receipt)
 def graph(info,source):
  assert support.checked(info['source'])==source
  assert info['objects']==dict(creator=info['objects']['creator'],**providers)
  parsed,binding=inspect(info['library']['path'],info['objects'],gate,stack)
  assert binding==info['binding'] and measured(parsed,stack)==info['stack']
  assert checked(info['loaded_before'])==checked(info['loaded_after'])==parsed['sections']['.text']['data']
  assert len(info['compilation'])==2
  for row in info['compilation']:
   assert row['arguments']==[report['compiler']['path']] and row['empty_PATH'] is True and row['returncode']==0
   assert support.checked(row['stdout'])==support.checked(info['objects']['creator']) and support.checked(row['stderr'])==b''
 graph(report['production'],author.SOURCE.read_bytes())
 rows=report['cases'];matrix=list(model.cases());assert len(matrix)==502 and len(rows)==504
 totals={}
 for row,case in zip(rows[:-2],matrix,strict=True):
  label,*parts=case;boot,work,owner,lengths=parts;roots,status,_=verify_row(row)
  assert row['label']==label and row['lengths']==list(lengths) and roots==(boot,work,owner)
  totals[str(status)]=totals.get(str(status),0)+1
 retained,new_owner=rows[-2:]
 assert retained['label']=='retained-owner-refusal' and retained['pointers']==rows[0]['pointers'] and retained['before']==rows[0]['after']
 _,status,_=verify_row(retained);assert status==-16;totals['-16']+=1
 assert new_owner['label']=='retained-work-fresh-owner' and new_owner['pointers'][:2]==retained['pointers'][:2]
 assert new_owner['pointers'][2]!=retained['pointers'][2] and new_owner['before'][:2]==retained['after'][:2]
 assert checked(new_owner['before'][2])[GUARD:-GUARD]==bytes(model.LENGTHS[2])
 _,status,_=verify_row(new_owner);assert status==0;totals['0']+=1
 assert report['results']==totals and report['production_calls']==504 and report['positive_calls']==66
 all_rows=list(rows);cases=mutation_cases()
 assert len(report['controls'])==2
 for info,(label,source),case in zip(report['controls'],mutations(author.SOURCE.read_bytes()),cases,strict=True):
  assert info['label']==label;graph(info,source);roots,_,_=verify_row(info['case'],True)
  assert roots==case[1:4] and info['case']['label']==label
  all_rows.append(info['case'])
 trace=[json.loads(line) for line in Path(report['trace']['path']).read_text().splitlines()]
 assert len(trace)==2*len(all_rows)
 for i,row in enumerate(all_rows):
  before={key:value for key,value in row.items() if key not in ('actual_u64','expected_signed','after')}
  assert trace[2*i]==dict(event='ENTER',**before) and trace[2*i+1]==dict(event='RETURN',**row)
 assert report['control_calls']==2 and report['subject_compiler_invocations']==6
 assert report['native_admission_compiler_invocations']==report['native_admission_calls']==3
 assert report['physical_grants']==report['physical_page_accesses']==report['guest_executions']==0
 assert report['pure_model']==model.selftest()
 return dict(status='PASS',saved_production_calls=504,saved_control_calls=2,new_native_subject_calls=0,new_compiler_calls=0,new_admission_calls=0,whole_root_bytes_and_bitmaps=True,physical_grants=0)

def run(args):
 output=args.output.resolve();output.mkdir(parents=True,exist_ok=False);(output/'blobs').mkdir()
 scratch=Path(os.environ['TMPDIR']);assert scratch.is_dir() and not scratch.stat().st_mode&0o077
 report=dict(schema=SCHEMA,status='FAIL',output=str(output),production_calls=0,control_calls=0,
  physical_grants=0,physical_page_accesses=0,guest_executions=0,actual_boot_authority_bound=False,
  owner_state='CANDIDATE',default_runtime_connected=False,full_linux_acceptance='HOLD',support_root=str(args.support_root.resolve()))
 write(output/'report.json',report)
 try:
  assert identity(args.compiler)['sha256']==COMPACT_SHA and identity(args.core_compiler)['sha256']==support.CORE_SHA
  assert author.SOURCE.read_bytes()==author.compose() and author.ABI.read_bytes()==author.encoded(author.contract())
  gate,stack=support.helpers(args.support_root.resolve());receipt,providers=provider_inputs(args.providers_report)
  release=release_binding(args.compiler,receipt)
  production,parsed=build(output,author.SOURCE.read_bytes(),args.compiler,args.core_compiler,providers,gate,stack,'creator')
  controls=[]
  for label,source in mutations(author.SOURCE.read_bytes()):
   info,control_parsed=build(output,source,args.compiler,args.core_compiler,providers,gate,stack,label)
   controls.append((label,info,control_parsed))
  inputs=source_inputs(args.support_root,gate,stack);report['source_inputs_before']=inputs
  lib,fn,address,text=load(production['library']['path'],parsed);production['loaded_before']=blob(output,text)
  rows=[];report['cases']=rows;totals={};retained=None
  for label,boot,work,owner,lengths in model.cases():
   row,buffers=call_case(output,fn,label,(boot,work,owner),lengths)
   rows.append(row);report['production_calls']=len(rows);key=str(row['expected_signed']);totals[key]=totals.get(key,0)+1
   if retained is None:retained=buffers
  actual=tuple(bytes(allocation)[GUARD:-GUARD] for allocation,_ in retained)
  row,_=call_case(output,fn,'retained-owner-refusal',actual,model.LENGTHS,buffers=retained)
  rows.append(row);report['production_calls']=len(rows);totals['-16']+=1
  fresh=retained[:2]+[guard(bytes(model.LENGTHS[2]),2)]
  actual=tuple(bytes(allocation)[GUARD:-GUARD] for allocation,_ in fresh)
  row,_=call_case(output,fn,'retained-work-fresh-owner',actual,model.LENGTHS,buffers=fresh)
  rows.append(row);report['production_calls']=len(rows);totals['0']+=1
  production['loaded_after']=blob(output,ctypes.string_at(address,len(text)));assert checked(production['loaded_before'])==checked(production['loaded_after'])
  completed=[]
  for (label,info,control_parsed),case in zip(controls,mutation_cases(),strict=True):
   control_lib,control_fn,control_address,control_text=load(info['library']['path'],control_parsed)
   info['loaded_before']=blob(output,control_text)
   row,_=call_case(output,control_fn,label,case[1:4],case[4],control=True)
   info.update(label=label,case=row,loaded_after=blob(output,ctypes.string_at(control_address,len(control_text))))
   assert checked(info['loaded_before'])==checked(info['loaded_after']);completed.append(info);report['control_calls']=len(completed)
  after=source_inputs(args.support_root,gate,stack);assert inputs==after
  report.update(status='PASS',source_inputs_after=after,compiler=identity(args.compiler),core_compiler=identity(args.core_compiler),
   providers_report=receipt,providers=providers,compact_release_reference=release,production=production,controls=completed,results=totals,positive_calls=totals['0'],
   subject_compiler_invocations=6,native_admission_compiler_invocations=3,native_admission_calls=3,
   trace=identity(output/'execution.jsonl'),pure_model=model.selftest(),
   artifacts=[identity(path) for path in sorted(output.rglob('*')) if path.is_file() and path.name!='report.json'])
  write(output/'report.json',report);saved=verify(json.loads((output/'report.json').read_bytes()));write(output/'saved-verification.json',saved)
 except BaseException as error:
  report['status']='FAIL';report['error']=repr(error)
  trace=output/'execution.jsonl'
  if trace.exists():
   events=[json.loads(line) for line in trace.read_text().splitlines()]
   report['retained_entries']=sum(r['event']=='ENTER' for r in events);report['retained_returns']=sum(r['event']=='RETURN' for r in events)
  report['completed_compiler_outputs']=len(list(output.glob('*.compile-*.stdout')))
  write(output/'report.json',report);raise
 return dict(status='PASS',production_calls=504,control_calls=2,results=totals,stack_required=production['stack']['required'],output=str(output),physical_grants=0)

def main():
 parser=argparse.ArgumentParser()
 for name in ('compiler','core-compiler','providers-report','support-root','output','verify-report'):parser.add_argument('--'+name,type=Path)
 args=parser.parse_args()
 if args.verify_report:
  assert not any((args.compiler,args.core_compiler,args.providers_report,args.support_root,args.output));result=verify(json.loads(args.verify_report.read_bytes()))
 else:
  assert all((args.compiler,args.core_compiler,args.providers_report,args.support_root,args.output));result=run(args)
 print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
