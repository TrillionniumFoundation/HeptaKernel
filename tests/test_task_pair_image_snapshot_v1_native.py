#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify five-page snapshots using the unchanged admission and stack gates."""
from __future__ import annotations
import argparse, ctypes, hashlib, importlib, json, re, shutil, subprocess, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_task_pair_image_snapshot_v1 as author
import task_pair_image_snapshot_v1_cases as model
SCHEMA='heptakernel.task-pair-image-snapshot-native.v1'
COMPILER_SHA='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
CORE_SHA='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
GUARD=64
MASK=(1<<64)-1
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
 path=Path(path).resolve();raw=path.read_bytes();return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def write(path,value):Path(path).write_bytes(author.encoded(value))
def blob(output,raw):
 digest=sha(raw);path=output/'blobs'/digest
 if not path.exists():path.write_bytes(raw)
 else:assert path.read_bytes()==raw
 return dict(path=str(path),bytes=len(raw),sha256=digest)
def checked(row):
 raw=Path(row['path']).read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['sha256'];return raw

def helpers(support):
 support=Path(support).resolve();sys.path.extend([str(support/'tools'),str(support/'tests')])
 gate=importlib.import_module('hia_tls_prelink');stack=importlib.import_module('check_disk_init_boot_stack')
 assert Path(gate.__file__).resolve().is_relative_to(support) and Path(stack.__file__).resolve().is_relative_to(support)
 return gate,stack

def compile_twice(output,source,compiler,stem):
 (output/(stem+'.hepta')).write_bytes(source);raws=[];commands=[]
 for index in range(2):
  args=[str(Path(compiler).resolve())];run=subprocess.run(args,input=source,capture_output=True,env={'PATH':''},timeout=300)
  stdout=output/(stem+'.compile-'+str(index)+'.stdout');stderr=output/(stem+'.compile-'+str(index)+'.stderr')
  stdout.write_bytes(run.stdout);stderr.write_bytes(run.stderr)
  commands.append(dict(arguments=args,empty_PATH=True,returncode=run.returncode,stdout=identity(stdout),stderr=identity(stderr)))
  assert run.returncode==0 and run.stdout.startswith(b'\x7fELF') and not run.stderr,(stem,run.returncode,run.stderr)
  raws.append(run.stdout)
 assert raws[0]==raws[1];obj=output/(stem+'.o');obj.write_bytes(raws[0]);return obj,commands

def link(output,obj,core,gate,stem):
 library=output/(stem+'.so')
 with gate.admitted_objects(output/(stem+'-admission'),[obj],[sha(obj.read_bytes())],Path(core)) as admitted:
  args=[shutil.which('ld'),'-shared','-Bsymbolic','--no-undefined','-z','noexecstack','-o',str(library),*map(str,admitted['paths'])]
  run=subprocess.run(args,capture_output=True,pass_fds=admitted['descriptors'],timeout=60)
  (output/(stem+'.link.stdout')).write_bytes(run.stdout);(output/(stem+'.link.stderr')).write_bytes(run.stderr)
  assert run.returncode==0 and not run.stderr,(run.returncode,run.stderr)
  inventory=admitted['inventory'];assert (inventory['objects'],inventory['records'],inventory['calls'])==(1,1,0)
  receipt=admitted['gate']
 return library,dict(arguments=args,returncode=run.returncode,inventory=inventory,gate=receipt)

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
 return final,dict(whole_text_equal=True,whole_abi_equal=True,no_imports=True,no_external_calls=True,exports=exports,
  text_sha256=sha(text['data']),text_bytes=len(text['data']),privileged_operations=0,
  stack=dict(bytes=bound['bytes'],required=required,capacity=65536,multiplier=3,reserve=4096,chain=bound['chain'],
   reachable_functions=len(analyzer.functions),checker=identity(stack.__file__),policy=identity(stack.POLICY),decoder=identity(decoder),full_image_stack_qualified=False))

def load_subject(library,parsed):
 lib=ctypes.CDLL(str(library));fn=getattr(lib,author.EXPORT)
 fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;fn.restype=ctypes.c_uint64
 address=ctypes.cast(fn,ctypes.c_void_p).value;symbol=parsed['symbols'][author.EXPORT]['value'];section=parsed['sections']['.text']
 text_address=address-symbol+section['address'];observed=ctypes.string_at(text_address,section['size']);assert observed==section['data']
 return lib,fn,text_address,observed

def guarded(raw,tag):
 data=bytes([0x41+tag])*GUARD+raw+bytes([0xb7-tag])*GUARD
 allocation=ctypes.create_string_buffer(data,len(data));return allocation,ctypes.addressof(allocation)+GUARD,data

def call_case(output,fn,label,old,pair,out,lengths,buffers=None):
 if buffers is None:buffers=[guarded(raw,i) for i,raw in enumerate((old,pair,out))]
 ranges=[(ptr-GUARD,ptr+len(raw)-GUARD) for _,ptr,raw in buffers]
 for i,(low,high) in enumerate(ranges):
  assert high>low
  for other_low,other_high in ranges[:i]:assert high<=other_low or other_high<=low
 before=[bytes(buffer) for buffer,_,_ in buffers]
 args=[item for buffer,length in zip(buffers,lengths,strict=True) for item in (buffer[1],length)]
 actual=fn(*args);signed=actual if actual<(1<<63) else actual-(1<<64);after=[bytes(buffer) for buffer,_,_ in buffers]
 wanted,expected=model.reference(old,pair,out,lengths)
 row=dict(label=label,lengths=list(lengths),actual_u64=actual,actual_signed=signed,expected_signed=wanted,
  pointers=[row[1] for row in buffers],before=[blob(output,x) for x in before],after=[blob(output,x) for x in after])
 with (output/'execution.jsonl').open('a') as log:log.write(json.dumps(row,sort_keys=True)+'\n');log.flush()
 assert signed==wanted,(label,signed,wanted)
 assert after[:2]==before[:2] and after[2]==before[2][:GUARD]+expected+before[2][-GUARD:],label
 if signed==0:model.execute_model(old,pair,expected)
 return row

def source_inputs(support,gate,stack):
 paths={Path(__file__).resolve(),Path(author.__file__).resolve(),Path(model.__file__).resolve(),author.SOURCE,author.ABI,
  gate.SOURCE,gate.LOCK,stack.POLICY,*[ROOT/name for name in author.PINS]}
 for module in list(sys.modules.values()):
  path=getattr(module,'__file__',None)
  if path and Path(path).is_file() and Path(path).resolve().is_relative_to(support):paths.add(Path(path).resolve())
 return [identity(p) for p in sorted(paths)]

def verify(report):
 assert report['schema']==SCHEMA and report['status']=='PASS'
 for row in report['source_inputs']:checked(row)
 assert sha(checked(report['compiler']))==COMPILER_SHA and sha(checked(report['core_compiler']))==CORE_SHA
 for row in report['artifacts']:checked(row)
 totals={};positives=0
 for row in report['cases']:
  before=[checked(x) for x in row['before']];after=[checked(x) for x in row['after']]
  assert [len(x) for x in before]==[4224,16512,24704] and [len(x) for x in after]==[4224,16512,24704]
  old,pair,out=[x[GUARD:-GUARD] for x in before]
  expected,result=model.reference(old,pair,out,row['lengths'])
  assert row['actual_signed']==row['expected_signed']==expected and row['actual_u64']==(expected&MASK)
  assert after[:2]==before[:2] and after[2]==before[2][:GUARD]+result+before[2][-GUARD:]
  for index,data in enumerate(before):assert data[:GUARD]==bytes([0x41+index])*GUARD and data[-GUARD:]==bytes([0xb7-index])*GUARD
  totals[str(expected)]=totals.get(str(expected),0)+1
  if expected==0:model.execute_model(old,pair,result);positives+=1
 assert len(report['cases'])==report['subject_calls']==64 and totals==report['results']
 assert report['positive_calls']==positives==18
 assert report['cases'][-2]['pointers']==report['cases'][-1]['pointers']
 assert report['cases'][-2]['after']==report['cases'][-1]['before']
 assert report['cases'][-2]['actual_u64']==0 and report['cases'][-1]['actual_u64']==(-16&MASK)
 assert checked(report['loaded_before'])==checked(report['loaded_after'])
 assert report['physical_page_accesses']==report['live_grants']==report['guest_executions']==0
 return dict(status='PASS',saved_subject_calls=len(report['cases']),new_subject_calls=0,physical_page_accesses=0)

def run(args):
 output=args.output.resolve();output.mkdir(parents=True,exist_ok=False);(output/'blobs').mkdir()
 report=dict(schema=SCHEMA,status='FAIL',output=str(output),subject_calls=0,physical_page_accesses=0,live_grants=0,guest_executions=0,full_linux_acceptance='HOLD')
 try:
  assert identity(args.compiler)['sha256']==COMPILER_SHA and identity(args.core_compiler)['sha256']==CORE_SHA
  assert author.SOURCE.read_bytes()==author.compose() and author.ABI.read_bytes()==author.encoded(author.contract())
  for name,digest in author.PINS.items():assert sha((ROOT/name).read_bytes())==digest
  gate,stack=helpers(args.support_root.resolve())
  obj,compiles=compile_twice(output,author.SOURCE.read_bytes(),args.compiler,'planner')
  library,linking=link(output,obj,args.core_compiler,gate,'planner');parsed,binding=inspect(library,obj,gate,stack)
  lib,fn,address,text=load_subject(library,parsed);before=blob(output,text);rows=[];totals={};positive=0;report['cases']=rows
  repeated_buffers=None
  for label,old,pair,plan,lengths in model.cases():
   if label=='zero-image-first':repeated_buffers=[guarded(raw,i) for i,raw in enumerate((old,pair,plan))]
   row=call_case(output,fn,label,old,pair,plan,lengths,repeated_buffers if label in ('zero-image-first','zero-image-repeat') else None);rows.append(row);report['subject_calls']=len(rows)
   key=str(row['actual_signed']);totals[key]=totals.get(key,0)+1;positive+=row['actual_signed']==0
  after=blob(output,ctypes.string_at(address,len(text)));assert checked(before)==checked(after)
  report.update(status='PASS',compiler=identity(args.compiler),core_compiler=identity(args.core_compiler),
   compilation=compiles,subject_compiler_invocations=2,native_admission_compiler_invocations=1,native_admission_calls=1,
   linking=linking,binding=binding,library=identity(library),object=identity(obj),source_inputs=source_inputs(args.support_root.resolve(),gate,stack),
   loaded_before=before,loaded_after=after,cases=rows,subject_calls=len(rows),positive_calls=positive,results=totals,
   independent_snapshot_model=model.selftest(),artifacts=[identity(p) for p in sorted(output.rglob('*')) if p.is_file() and p.name!='report.json'])
  write(output/'report.json',report);saved=json.loads((output/'report.json').read_bytes());receipt=verify(saved);write(output/'saved-verification.json',receipt)
 except BaseException as error:
  trace=output/'execution.jsonl'
  if trace.exists():report['retained_completed_native_calls']=sum(1 for _ in trace.open())
  report['status']='FAIL';report['error']=type(error).__name__+': '+str(error);write(output/'report.json',report);raise
 return dict(status='PASS',output=str(output),subject_calls=report['subject_calls'],results=totals,stack=binding['stack']['required'])

def main():
 p=argparse.ArgumentParser()
 for name in ('compiler','core-compiler','support-root','output','verify-report'):p.add_argument('--'+name,type=Path)
 args=p.parse_args()
 if args.verify_report:result=verify(json.loads(args.verify_report.read_bytes()))
 else:
  assert all((args.compiler,args.core_compiler,args.support_root,args.output));result=run(args)
 print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
