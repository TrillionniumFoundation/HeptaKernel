#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native whole-byte image application with original admission and stack gates."""
from __future__ import annotations
import argparse,ctypes,hashlib,json,os,re,shutil,sys,zlib
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_task_pair_image_apply_v1 as author
import task_pair_image_apply_v1_cases as model
import test_task_pair_image_plan_v1_native as support
SCHEMA='heptakernel.task-pair-image-apply-native.v1'
GUARD=64;MASK=(1<<64)-1
sha=support.sha;identity=support.identity
def write(path,value):Path(path).write_bytes(author.encoded(value))

def blob(output,raw):
 digest=sha(raw);packed=zlib.compress(raw,9);path=output/'blobs'/(digest+'.z')
 if path.exists():assert path.read_bytes()==packed
 else:path.write_bytes(packed)
 return dict(path=str(path),bytes=len(raw),sha256=digest,stored_bytes=len(packed),stored_sha256=sha(packed),codec='zlib')

def checked(row):
 packed=Path(row['path']).read_bytes()
 assert row['codec']=='zlib' and len(packed)==row['stored_bytes'] and sha(packed)==row['stored_sha256']
 assert 0<=row['bytes']<=1048576
 decoder=zlib.decompressobj();raw=decoder.decompress(packed,row['bytes']+1)
 assert decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail
 assert len(raw)==row['bytes'] and sha(raw)==row['sha256'];return raw

def inspect(library,obj,gate,stack):
 original=gate.elf(obj.read_bytes());final=gate.elf(library.read_bytes());text=final['sections']['.text']
 assert text['data']==original['sections']['.text']['data']
 assert final['sections']['.hia.abi']['data']==original['sections']['.hia.abi']['data']
 assert not any(r['name'] and r['section']==0 for r in final['records'])
 assert not any(r['size'] for r in final['sections'].values() if r['type'] in (4,9))
 exports={name:row['value'] for name,row in final['symbols'].items() if row['info']==18 and row['section']==text['index']}
 assert set(exports)=={author.EXPORT}
 decoder=Path(shutil.which('objdump')).resolve();instructions=stack.decode(text['data'],text['address'],decoder)
 forbidden={'rdmsr','wrmsr','swapgs','syscall','sysret','sysretq','iret','iretq','cli','sti','hlt','in','out','invlpg','lidt','lgdt','ltr','wrfsbase','wrgsbase','rdfsbase','rdgsbase','int','int3','int1','vmmcall','vmcall'}
 for instruction in instructions.values():
  assert instruction.operation not in forbidden
  assert not re.search(r'\b(?:cs|ds|es|fs|gs|ss|cr[0-9]|dr[0-9])\b',instruction.operands)
 symbols={n:r['value'] for n,r in final['symbols'].items()}
 policy=stack.load_policy();assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
 analyzer=stack.Analyzer(instructions,[(text['address'],text['address']+text['size'])],symbols,-1,65536)
 bound=analyzer.function(symbols[author.EXPORT]);assert bound['return_sites']>0 and not analyzer.handoff_sites
 required=3*(bound['bytes']+8)+4096;assert required<=65536,required
 return final,dict(whole_text_equal=True,whole_abi_equal=True,no_imports=True,exports=exports,text_sha256=sha(text['data']),text_bytes=len(text['data']),
  stack=dict(bytes=bound['bytes'],required=required,capacity=65536,multiplier=3,reserve=4096,chain=bound['chain'],reachable_functions=len(analyzer.functions),checker=identity(stack.__file__),policy=identity(stack.POLICY),decoder=identity(decoder),full_image_stack_qualified=False))

def load(library,parsed):
 lib=ctypes.CDLL(str(library));fn=getattr(lib,author.EXPORT)
 fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;fn.restype=ctypes.c_uint64
 address=ctypes.cast(fn,ctypes.c_void_p).value;symbol=parsed['symbols'][author.EXPORT]['value'];section=parsed['sections']['.text']
 text_address=address-symbol+section['address'];observed=ctypes.string_at(text_address,section['size']);assert observed==section['data']
 return lib,fn,text_address,observed

def guard(raw,index):
 data=bytes([0x41+index])*GUARD+raw+bytes([0xb7-index])*GUARD
 allocated=ctypes.create_string_buffer(data,len(data));return allocated,ctypes.addressof(allocated)+GUARD

def journal(output,row):
 with (output/'execution.jsonl').open('a') as log:
  log.write(json.dumps(row,sort_keys=True)+'\n');log.flush();os.fsync(log.fileno())

def call_case(output,fn,label,roots,lengths,*,buffers=None,control=False):
 buffers=[guard(raw,i) for i,raw in enumerate(roots)] if buffers is None else buffers
 before=[bytes(allocated) for allocated,_ in buffers]
 assert [raw[GUARD:-GUARD] for raw in before]==list(roots)
 ranges=[(pointer-GUARD,pointer+len(raw)-GUARD) for (_,pointer),raw in zip(buffers,before,strict=True)]
 for i,(low,high) in enumerate(ranges):
  assert low>0 and high>low and high<=1<<64
  assert all(high<=lo or hi<=low for lo,hi in ranges[:i])
 wanted,expected=model.reference(*roots,lengths)
 begin=dict(label=label,lengths=list(lengths),pointers=[pointer for _,pointer in buffers],before=[blob(output,raw) for raw in before],control=control)
 journal(output,dict(event='ENTER',**begin))
 args=[value for (_,pointer),length in zip(buffers,lengths,strict=True) for value in (pointer,length)]
 actual=fn(*args);after=[bytes(allocated) for allocated,_ in buffers]
 row=dict(**begin,actual_u64=actual,expected_signed=wanted,after=[blob(output,raw) for raw in after])
 journal(output,dict(event='RETURN',**row))
 assert actual==(wanted&MASK),(label,actual,wanted)
 for i,(old,new) in enumerate(zip(before,after,strict=True)):
  assert old[:GUARD]==new[:GUARD]==bytes([0x41+i])*GUARD
  assert old[-GUARD:]==new[-GUARD:]==bytes([0xb7-i])*GUARD
 observed=tuple(raw[GUARD:-GUARD] for raw in after)
 assert observed[0]==roots[0]
 if control:assert observed!=expected,label+' mutation was not detected'
 else:assert observed==expected,label+' complete root mismatch'
 return row,buffers

def build(output,source,args,gate,stack,stem):
 obj,compilation=support.compile_twice(output,source,args.compiler,stem)
 library,linking=support.link(output,obj,args.core_compiler,gate,stem)
 parsed,binding=inspect(library,obj,gate,stack)
 return dict(object=identity(obj),library=identity(library),compilation=compilation,linking=linking,binding=binding,source=identity(output/(stem+'.hepta'))),parsed

def source_inputs(support_root,gate,stack):
 paths={author.SOURCE,author.ABI,ROOT/'src/task_pair_image_plan_v1.hepta',gate.SOURCE,gate.LOCK,stack.POLICY}
 roots=(ROOT,Path(support_root).resolve())
 for module in tuple(sys.modules.values()):
  name=getattr(module,'__file__',None)
  if name:
   path=Path(name).resolve()
   if path.is_file() and any(path.is_relative_to(base) for base in roots):paths.add(path)
 return [identity(path) for path in sorted(paths)]

def mutations(source):
 functions={match.group(1):match.group(0) for match in re.finditer(rb'^fn (\w+)\(.*?^end\n',source,re.M|re.S)}
 body=functions[b'ap_snapshots'];needle=b'{"function":"ap_copy"}'
 assert body.count(needle)==5
 at=body.rindex(needle);changed=body[:at]+body[at:].replace(needle,b'{"function":"ap_skip"}',1)
 skip=b'''fn ap_skip(source:readbuf,target:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(source:readbuf,target:mutbuf)
  success:u64 = const() {"value":0}
  ret(success)
end
'''
 yield 'omitted-last-snapshot',source.replace(body,changed)+skip
 main=functions[author.EXPORT.encode()];lines=main.splitlines(keepends=True)
 first=next(i for i,line in enumerate(lines) if b'{"function":"ap_snapshots"}' in line)
 second=next(i for i,line in enumerate(lines) if b'{"function":"ap_images"}' in line)
 assert first+1==second
 lines[first],lines[second]=lines[second],lines[first]
 yield 'images-before-snapshots',source.replace(main,b''.join(lines))

def verify_row(row,*,control=False):
 before=[checked(item) for item in row['before']];after=[checked(item) for item in row['after']]
 sizes=[size+2*GUARD for size in model.LENGTHS]
 assert list(map(len,before))==list(map(len,after))==sizes
 roots=tuple(raw[GUARD:-GUARD] for raw in before);status,wanted=model.reference(*roots,row['lengths'])
 assert row['expected_signed']==status and row['actual_u64']==(status&MASK) and row['control']==control
 assert len(row['pointers'])==3
 intervals=[(p-GUARD,p+len(raw)-GUARD) for p,raw in zip(row['pointers'],before,strict=True)]
 for i,(low,high) in enumerate(intervals):
  assert 0<low<high<=1<<64
  assert all(high<=lo or hi<=low for lo,hi in intervals[:i])
 for i,(old,new) in enumerate(zip(before,after,strict=True)):
  assert old[:GUARD]==new[:GUARD]==bytes([0x41+i])*GUARD
  assert old[-GUARD:]==new[-GUARD:]==bytes([0xb7-i])*GUARD
 observed=tuple(raw[GUARD:-GUARD] for raw in after);assert observed[0]==roots[0]
 assert (observed!=wanted) if control else (observed==wanted)
 return roots,status

def verify(report):
 assert report['schema']==SCHEMA and report['status']=='PASS'
 for item in report['source_inputs_before']+report['source_inputs_after']+report['artifacts']:support.checked(item)
 assert report['source_inputs_before']==report['source_inputs_after']
 assert sha(support.checked(report['compiler']))==support.COMPILER_SHA
 assert sha(support.checked(report['core_compiler']))==support.CORE_SHA
 support_root=Path(report['support_root']);gate,stack=support.helpers(support_root)
 def graph(info,source):
  obj=Path(info['object']['path']);library=Path(info['library']['path'])
  assert identity(obj)==info['object'] and identity(library)==info['library']
  assert support.checked(info['source'])==source
  parsed,binding=inspect(library,obj,gate,stack);assert binding==info['binding']
  assert checked(info['loaded_before'])==parsed['sections']['.text']['data']==checked(info['loaded_after'])
  assert len(info['compilation'])==2
  for row in info['compilation']:
   assert row['arguments']==[report['compiler']['path']] and row['empty_PATH'] is True and row['returncode']==0
   assert support.checked(row['stdout'])==obj.read_bytes() and support.checked(row['stderr'])==b''
 graph(report['production'],author.SOURCE.read_bytes())
 assert author.SOURCE.read_bytes()==author.compose() and author.ABI.read_bytes()==author.encoded(author.contract())
 rows=report['cases'];matrix=list(model.cases());assert len(rows)==len(matrix)+1==1795
 totals={}
 for row,case in zip(rows[:-1],matrix,strict=True):
  label,*rest=case;plan,arena,work,lengths=rest
  roots,status=verify_row(row)
  assert row['label']==label and row['lengths']==list(lengths) and roots==(plan,arena,work)
  totals[str(status)]=totals.get(str(status),0)+1
 reuse=rows[-1];assert reuse['label']=='retained-actual-work-reuse'
 assert reuse['pointers']==rows[0]['pointers'] and reuse['before']==rows[0]['after']
 _,status=verify_row(reuse);assert status==-16;totals['-16']+=1
 assert report['results']==totals and report['production_calls']==1795
 assert report['positive_calls']==755 and report['control_calls']==2
 assert report['subject_compiler_invocations']==6 and report['native_admission_compiler_invocations']==report['native_admission_calls']==3
 all_rows=list(rows)
 for info,(label,source) in zip(report['controls'],mutations(author.SOURCE.read_bytes()),strict=True):
  assert info['label']==label;graph(info,source);verify_row(info['case'],control=True)
  assert info['case']['label']==label and tuple(checked(item)[GUARD:-GUARD] for item in info['case']['before'])==model.fixture()[:3]
  all_rows.append(info['case'])
 trace=[json.loads(line) for line in Path(report['trace']['path']).read_text().splitlines()]
 assert len(trace)==2*len(all_rows)
 for i,row in enumerate(all_rows):
  entered={key:value for key,value in row.items() if key not in ('actual_u64','expected_signed','after')}
  assert trace[2*i]==dict(event='ENTER',**entered)
  assert trace[2*i+1]==dict(event='RETURN',**row)
 assert report['pure_model']==model.selftest()
 assert report['guest_executions']==report['physical_grants']==report['physical_page_accesses']==0
 return dict(status='PASS',saved_production_calls=1795,saved_control_calls=2,new_native_subject_calls=0,new_compiler_calls=0,new_admission_calls=0,complete_ordered_inputs_and_outputs=True)

def run(args):
 output=args.output.resolve();output.mkdir(parents=True,exist_ok=False);(output/'blobs').mkdir()
 scratch=Path(os.environ['TMPDIR']).resolve();assert scratch.is_dir() and not (scratch.stat().st_mode&0o077)
 report=dict(schema=SCHEMA,status='FAIL',output=str(output),production_calls=0,control_calls=0,
  physical_page_accesses=0,physical_grants=0,guest_executions=0,legacy_claim_revoked=False,
  alias_arena_physical_binding_qualified=False,default_runtime_changed=False,full_linux_acceptance='HOLD',
  support_root=str(args.support_root.resolve()),tmpdir=str(scratch))
 write(output/'report.json',report)
 try:
  assert identity(args.compiler)['sha256']==support.COMPILER_SHA
  assert identity(args.core_compiler)['sha256']==support.CORE_SHA
  assert author.SOURCE.read_bytes()==author.compose() and author.ABI.read_bytes()==author.encoded(author.contract())
  for path,digest in author.PINS.items():assert sha((ROOT/path).read_bytes())==digest
  gate,stack=support.helpers(args.support_root.resolve())
  production,parsed=build(output,author.SOURCE.read_bytes(),args,gate,stack,'apply')
  controls=[]
  for label,source in mutations(author.SOURCE.read_bytes()):
   info,control_parsed=build(output,source,args,gate,stack,label)
   controls.append((label,info,control_parsed))
  inputs=source_inputs(args.support_root,gate,stack)
  report['source_inputs_before']=inputs
  lib,fn,text_address,text=load(Path(production['library']['path']),parsed)
  production['loaded_before']=blob(output,text)
  rows=[];totals={};retained=None
  report['cases']=rows
  for label,plan,arena,work,lengths in model.cases():
   row,buffers=call_case(output,fn,label,(plan,arena,work),lengths)
   rows.append(row);report['production_calls']=len(rows)
   key=str(row['expected_signed']);totals[key]=totals.get(key,0)+1
   if retained is None:retained=buffers
  retained_roots=tuple(bytes(buffer)[GUARD:-GUARD] for buffer,_ in retained)
  row,_=call_case(output,fn,'retained-actual-work-reuse',retained_roots,model.LENGTHS,buffers=retained)
  rows.append(row);report['production_calls']=len(rows);totals['-16']+=1
  production['loaded_after']=blob(output,ctypes.string_at(text_address,len(text)))
  assert checked(production['loaded_before'])==checked(production['loaded_after'])
  final_controls=[]
  for label,info,control_parsed in controls:
   control_lib,control_fn,address,before=load(Path(info['library']['path']),control_parsed)
   info['loaded_before']=blob(output,before)
   row,_=call_case(output,control_fn,label,model.fixture()[:3],model.LENGTHS,control=True)
   info.update(label=label,case=row,loaded_after=blob(output,ctypes.string_at(address,len(before))))
   assert checked(info['loaded_before'])==checked(info['loaded_after'])
   final_controls.append(info);report['control_calls']=len(final_controls)
  after_inputs=source_inputs(args.support_root,gate,stack);assert inputs==after_inputs
  report.update(status='PASS',compiler=identity(args.compiler),core_compiler=identity(args.core_compiler),
   production=production,controls=final_controls,source_inputs_after=after_inputs,
   results=totals,positive_calls=totals['0'],subject_compiler_invocations=6,
   native_admission_compiler_invocations=3,native_admission_calls=3,
   trace=identity(output/'execution.jsonl'),pure_model=model.selftest(),
   artifacts=[identity(path) for path in sorted(output.rglob('*')) if path.is_file() and path.name!='report.json'])
  write(output/'report.json',report)
  saved=verify(json.loads((output/'report.json').read_bytes()));write(output/'saved-verification.json',saved)
 except BaseException as error:
  report['status']='FAIL';report['error']=type(error).__name__+': '+str(error)
  trace=output/'execution.jsonl'
  if trace.exists():
   events=[json.loads(line) for line in trace.read_text().splitlines()]
   report['retained_entries']=sum(row['event']=='ENTER' for row in events)
   report['retained_returns']=sum(row['event']=='RETURN' for row in events)
  write(output/'report.json',report);raise
 return dict(status='PASS',output=str(output),production_calls=report['production_calls'],control_calls=report['control_calls'],results=totals,stack_required=production['binding']['stack']['required'])

def main():
 p=argparse.ArgumentParser()
 for name in ('compiler','core-compiler','support-root','output','verify-report'):p.add_argument('--'+name,type=Path)
 args=p.parse_args()
 if args.verify_report:
  assert not any((args.compiler,args.core_compiler,args.support_root,args.output))
  result=verify(json.loads(args.verify_report.read_bytes()))
 else:
  assert all((args.compiler,args.core_compiler,args.support_root,args.output));result=run(args)
 print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
