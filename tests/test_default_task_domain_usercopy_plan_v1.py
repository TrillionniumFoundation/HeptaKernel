#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary allocated-buffer host calls and zero-execution saved replay."""
from __future__ import annotations
import argparse,ast,contextlib,ctypes,errno,fcntl,hashlib,json,lzma,os,struct,sys,time,traceback
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
PROJECT_READS=set()
PROCESS_EVENTS=[]
NATIVE_EVENTS=[]
AUDIT_PHASE='imports'
ALLOWED_LIBRARY=None
def audit(event,args):
 if event=='open' and isinstance(args[0],(str,bytes)):
  path=Path(os.fsdecode(args[0])).resolve()
  if path.is_relative_to(ROOT) and path.is_file():PROJECT_READS.add(str(path.relative_to(ROOT)))
 if event=='subprocess.Popen':
  PROCESS_EVENTS.append(dict(executable=str(args[0]),argv=[str(x) for x in args[1]],phase=AUDIT_PHASE))
  assert AUDIT_PHASE=='graph-verification' and Path(args[0]).resolve()==Path('/usr/bin/objdump').resolve(),PROCESS_EVENTS[-1]
 if event=='ctypes.dlopen':
  NATIVE_EVENTS.append(dict(path=str(args[0]),phase=AUDIT_PHASE))
  assert AUDIT_PHASE=='native' and args[0]==ALLOWED_LIBRARY,NATIVE_EVENTS[-1]
sys.addaudithook(audit)
import default_task_domain_usercopy_plan_v1_cases as cases
import default_task_domain_usercopy_plan_v1_reference as model
import default_task_domain_usercopy_plan_v1_anon_cases as anonymous
SCHEMA='heptakernel.default-task-domain-usercopy-plan-v1-host.v1'
OPS={
 'owner_init':('native_default_task_domain_owner_init',(16384,4640)),
 'owner_check':('native_default_task_domain_owner_check',(16384,4640)),
 'paging_init':('native_default_task_domain_paging_init',(64,65600,24704)),
 'paging_check':('native_default_task_domain_paging_check',(64,65600,24704)),
 'vm_init':('native_default_task_domain_vm_state_init',(64,24704,122880)),
 'vm_check':('native_default_task_domain_vm_state_check',(64,122880)),
 **{k:(model.EXPORTS[k],v) for k,v in model.SIZES.items()}}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
 p=Path(path).resolve();raw=p.read_bytes()
 return dict(path=str(p),bytes=len(raw),sha256=sha(raw))
def save(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def checked(row):
 raw=Path(row['path']).read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
 return raw
def source_paths(include_graph=True):
 paths={Path(__file__),Path(cases.__file__),Path(model.__file__)}
 if include_graph:
  import default_task_domain_usercopy_plan_v1_build_support as build
  paths.add(Path(build.__file__))
  paths.update(Path(p) if Path(p).is_absolute() else ROOT/Path(p) for p in build.source_paths())
 todo=list(paths);seen=set()
 while todo:
  p=todo.pop().resolve()
  if p in seen:continue
  assert p.is_relative_to(ROOT) and p.is_file(),p
  seen.add(p)
  if p.suffix!='.py':continue
  for n in ast.walk(ast.parse(p.read_bytes())):
   names=[a.name for a in n.names] if isinstance(n,ast.Import) else [n.module] if isinstance(n,ast.ImportFrom) and n.module else []
   for name in names:
    first=name.split('.')[0]
    if not include_graph and first=='default_task_domain_usercopy_plan_v1_build_support':continue
    candidates=[base/(first+'.py') for base in (ROOT/'tests',ROOT/'tools',ROOT)]
    found=[q for q in candidates if q.is_file()]
    assert len(found)<=1,(name,found)
    for q in found:
     if q.resolve() not in seen:todo.append(q)
 return sorted(seen)
def snapshot(O,include_graph=True):
 rows={}
 for p in source_paths(include_graph):
  name=str(p.relative_to(ROOT));raw=p.read_bytes();dest=O/'inputs'/name;dest.parent.mkdir(parents=True,exist_ok=True)
  dest.write_bytes(raw);assert p.read_bytes()==dest.read_bytes()==raw
  rows[name]=identity(p)
 return rows
def verify_sources(rows,O):
 for name,row in rows.items():
  assert Path(name).is_absolute() is False and '..' not in Path(name).parts
  assert Path(row['path']).resolve()==ROOT/name
  assert checked(row)==(O/'inputs'/name).read_bytes()
def expected(entry,bodies,views):
 before=tuple(bytes(b) for b in bodies)
 sizes=OPS[entry][1];assert len(views)==len(sizes)==len(before)
 arguments=[];lengths=[]
 for body,v,size in zip(before,views,sizes,strict=True):
  off,n=v['offset'],v['length'];assert 0<=off and len(body)-off>=max(size,n)
  arguments.append(body[off:]);lengths.append(n)
 if entry.startswith('owner_'):
  result,after,detail=model.owner.predict('domain_'+entry.split('_')[1],arguments,lengths)
 elif entry.startswith('paging_'):
  result,after,detail=model.paging.predict(entry.split('_')[1],arguments,lengths)
 elif entry=='vm_init':
  assert tuple(lengths)==sizes
  config,image,context=arguments
  code,_,_=model.paging.predict('check',(config,context,image))
  assert code==0
  result=0;after=(config,image,model.initial_vm(config,context));detail={'stage':'original-vm-init-model'}
 elif entry=='vm_check':
  assert tuple(lengths)==sizes
  result,stage=model.admission(arguments[0],arguments[1]);after=tuple(arguments);detail={'stage':stage}
 else:result,after,detail=model.predict(entry,arguments,lengths)
 whole=tuple(body[:v['offset']]+changed for body,v,changed in zip(before,views,after,strict=True))
 assert tuple(map(len,whole))==tuple(map(len,before))
 return result,whole,detail
class Buffer:
 def __init__(self,name,body):
  self.name=name;self.n=len(body);self.guard=hashlib.shake_256(('guard/'+name).encode()).digest(64)
  self.storage=ctypes.create_string_buffer(self.n+64)
  ctypes.memmove(ctypes.addressof(self.storage),self.guard[:32]+bytes(body)+self.guard[32:],self.n+64)
  self.address=ctypes.addressof(self.storage)+32
 def body(self):return self.storage.raw[32:-32]
 def guards(self):return self.storage.raw[:32]+self.storage.raw[-32:]
 def ptr(self,offset,length):
  assert 0<=offset<=self.n and 0<=length<=self.n-offset
  return self.address+offset
def elf_text(raw):
 assert raw[:6]==b'\x7fELF\x02\x01'
 off=struct.unpack_from('<Q',raw,40)[0];width,count,strings=struct.unpack_from('<HHH',raw,58);assert width==64
 rows=[struct.unpack_from('<IIQQQQIIQQ',raw,off+64*i) for i in range(count)]
 nrow=rows[strings];names=raw[nrow[4]:nrow[4]+nrow[5]]
 def name(table,index):return table[index:table.find(b'\0',index)].decode()
 sections={name(names,r[0]):r for r in rows};symbols={}
 for row in rows:
  if row[1] not in (2,11):continue
  strings=rows[row[6]];st=raw[strings[4]:strings[4]+strings[5]]
  assert row[9]==24
  for at in range(row[4],row[4]+row[5],24):
   nm,info,other,section,value,size=struct.unpack_from('<IBBHQQ',raw,at)
   if nm and section and (info&15)==2:symbols[name(st,nm)]=(value,size)
 t=sections['.text'];return t[3],raw[t[4]:t[4]+t[5]],symbols
@contextlib.contextmanager
def frozen_library(path,O,report,*,reject_after_load=False):
 original=Path(path).read_bytes();fd=os.memfd_create('domain-usercopy-plan-v1',os.MFD_ALLOW_SEALING|os.MFD_CLOEXEC)
 try:
  at=0
  while at<len(original):
   n=os.write(fd,original[at:]);assert n>0;at+=n
  assert os.pread(fd,len(original)+1,0)==original
  wanted=fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL
  fcntl.fcntl(fd,fcntl.F_ADD_SEALS,wanted);actual=fcntl.fcntl(fd,fcntl.F_GET_SEALS);assert actual==wanted
  denied=None
  try:os.pwrite(fd,b'\0',0)
  except OSError as e:denied=e.errno
  assert denied==errno.EPERM and os.pread(fd,len(original)+1,0)==original
  sealed='/proc/self/fd/'+str(fd)
  global ALLOWED_LIBRARY
  ALLOWED_LIBRARY=sealed
  report['library_load_attempts']+=1;save(Path(report['output'])/'report.json',report)
  library=ctypes.CDLL(sealed,mode=os.RTLD_NOW|os.RTLD_LOCAL)
  report['new_library_loads']+=1;save(Path(report['output'])/'report.json',report)
  if reject_after_load:raise RuntimeError('diagnostic rejection after actual CDLL success')
  text_address,text,symbols=elf_text(original)
  functions={}
  bases=set()
  for entry,(symbol,sizes) in OPS.items():
   f=getattr(library,symbol);f.argtypes=[ctypes.c_void_p,ctypes.c_size_t]*len(sizes);f.restype=ctypes.c_uint64
   address=ctypes.cast(f,ctypes.c_void_p).value
   assert symbol in symbols
   bases.add(address-symbols[symbol][0]);functions[entry]=f
  assert len(bases)==1;base=bases.pop();loaded=ctypes.string_at(base+text_address,len(text))
  assert loaded==text
  (O/'loaded-text.bin').write_bytes(loaded)
  maps=[]
  for line in Path('/proc/self/maps').read_text().splitlines():
   fields=line.split();lo,hi=(int(x,16) for x in fields[0].split('-'))
   if lo<=base+text_address<hi:
    assert fields[1]=='r-xp' and base+text_address+len(text)<=hi and 'memfd:domain-usercopy-plan-v1' in line
    maps.append(line)
  assert len(maps)==1
  receipt=dict(original=identity(path),fd=fd,sealed_path=sealed,actual_seals=actual,required_seals=wanted,
    actual_write_rejection_errno=denied,complete_file_readback=True,loaded_text=identity(O/'loaded-text.bin'),
    loaded_text_base=hex(base+text_address),mapped_text=maps,fd_open_during_calls=True,
    physical_addresses_dereferenced=False)
  save(O/'loaded-library.json',receipt)
  report['admitted_library_loads']+=1;save(Path(report['output'])/'report.json',report)
  yield functions,receipt
  assert os.pread(fd,len(original)+1,0)==original and Path(path).read_bytes()==original
 finally:
  ALLOWED_LIBRARY=None
  os.close(fd)

class Store:
 def __init__(self,root,create=True):
  self.root=Path(root);self.directory=self.root/'buffers'
  if create:self.directory.mkdir(exist_ok=True)
  else:assert self.directory.is_dir()
 def put(self,raw):
  raw=bytes(raw);digest=sha(raw);p=self.directory/(digest+'.xz')
  if not p.exists():p.write_bytes(lzma.compress(raw,preset=1))
  return dict(path=str(p.relative_to(self.root)),bytes=len(raw),sha256=digest,compressed=identity(p))
 def get(self,row):
  name=row['path'];assert name=='buffers/'+row['sha256']+'.xz' and 0<=row['bytes']<=1048576
  p=self.root/name;assert Path(row['compressed']['path']).resolve()==p.resolve()
  compressed=checked(row['compressed']);assert len(compressed)<=1048576
  decoder=lzma.LZMADecompressor();raw=decoder.decompress(compressed,max_length=1048577)
  assert decoder.eof and not decoder.unused_data and len(raw)==row['bytes'] and sha(raw)==row['sha256']
  return raw
def verify_observation(entry,bodies,views,result,after,guards_before,guards_after):
 wanted,roots,detail=expected(entry,bodies,views)
 assert result==wanted,dict(entry=entry,actual=result,wanted=wanted)
 assert tuple(after)==roots,dict(entry=entry,reason='complete allocated root differs')
 assert guards_before==guards_after,dict(entry=entry,reason='allocation canary differs')
 return detail
def setup_spec(slot):
 f=cases.fixture(slot);context=bytearray(f['context_before_vm']);context[4096:8736]=bytes(4640)
 bodies={'domain':f['domain'],'config':f['config'],'context':bytes(context),'image':bytes(24704)}
 commands=[
 ('owner_init',('domain','context'),(0,4096)),
 ('owner_check',('domain','context'),(0,4096)),
 ('paging_init',('config','context','image'),(0,0,0)),
 ('paging_check',('config','context','image'),(0,0,0)),
 ('vm_init',('config','image','context'),(0,0,0)),
 ('vm_check',('config','context'),(0,0)),
 ('bind',('config','context'),(0,0))]
 return f,bodies,commands
def designed_calls():
 """Replayable pure setup sequence followed by independently designed cases."""
 for slot in (0,1):
  f,state,commands=setup_spec(slot)
  for index,(entry,keys,offsets) in enumerate(commands):
   bodies=tuple(state[k] for k in keys)
   views=tuple(dict(offset=o,length=n) for o,n in zip(offsets,OPS[entry][1],strict=True))
   name=f'domain{slot}/setup/{index}-{entry}'
   result,after,detail=expected(entry,bodies,views);assert result==0
   yield dict(name=name,phase='setup',slot=slot,entry=entry,bodies=bodies,views=views,
       allocation_ids=[f'domain{slot}/setup/'+key for key in keys])
   for key,body in zip(keys,after,strict=True):state[key]=body
  assert state['context']==f['bound'] and state['image']==f['image']
 for row in cases.campaign():
  yield dict(name=row['name'],phase='case',slot=row['slot'],entry=row['entry'],bodies=row['bodies'],
    views=tuple(dict(offset=0,length=n) for n in row['lengths']),category=row['category'],
    allocation_ids=[row['name']+'/'+str(i) for i in range(len(row['bodies']))])

def all_designed_calls():
 yield from designed_calls()
 yield from anonymous_calls()
def anonymous_calls():
 for group in anonymous.groups():
  config,context=bytes(group['config']),bytes(group['context'])
  assert len(context)==122880 and not any(context[57344:57408])
  state={'config':config,'domain':context[40960:57344],'context':context}
  for i,(entry,keys,offsets) in enumerate((
    ('owner_check',('domain','context'),(0,4096)),
    ('vm_check',('config','context'),(0,0)),
    ('bind',('config','context'),(0,0)))):
   bodies=tuple(state[k] for k in keys)
   views=tuple(dict(offset=o,length=n) for o,n in zip(offsets,OPS[entry][1],strict=True))
   result,after,_=expected(entry,bodies,views);assert result==0
   yield dict(name=group['name']+'/setup/'+str(i)+'-'+entry,phase='anonymous-setup',slot=group['slot'],
    entry=entry,bodies=bodies,views=views,allocation_ids=[group['name']+'/setup/'+k for k in keys])
   for k,b in zip(keys,after,strict=True):state[k]=b
  for row in group['rows']:
   assert row['entry']=='plan' and row['slot']==group['slot'] and row['bodies'][1]==state['context']
   yield dict(name=row['name'],phase='anonymous',slot=row['slot'],entry='plan',bodies=tuple(row['bodies']),
    views=tuple(dict(offset=0,length=n) for n in row['lengths']),category=row['category'],
    allocation_ids=[row['name']+'/request',group['name']+'/setup/context',row['name']+'/plan'])

class Campaign:
 def __init__(self,O,functions,counts):
  self.O=O;self.functions=functions;self.counts=counts;self.store=Store(O)
  self.journal=(O/'calls.jsonl').open('x');self.stream=lzma.open(O/'observations.jsonl.xz','wt',encoding='utf-8')
 def close(self):self.stream.close();self.journal.close()
 def call(self,name,phase,slot,entry,buffers,views,category=None):
  before=tuple(b.body() for b in buffers);gb=[b.guards().hex() for b in buffers]
  wanted,expected_roots,detail=expected(entry,before,views)
  argv=[]
  for b,v in zip(buffers,views,strict=True):argv.extend((b.ptr(v['offset'],v['length']),v['length']))
  row=dict(name=name,phase=phase,slot=slot,entry=entry,export=OPS[entry][0],views=views,category=category,
    before=[self.store.put(b) for b in before],expected_result=str(wanted),guards_before=gb,
    allocation_ids=[b.name for b in buffers],allocations=[dict(address=hex(b.address),bytes=b.n,guard_bytes=32) for b in buffers],
    actual_view_addresses=[hex(value) for value in argv[::2]])
  self.counts['attempted']+=1
  self.journal.write(json.dumps(dict(event='begin',name=name,entry=entry,attempt=self.counts['attempted']))+'\n');self.journal.flush()
  result=int(self.functions[entry](*argv))
  self.counts['returned']+=1;self.counts['entries'][entry]=self.counts['entries'].get(entry,0)+1
  self.journal.write(json.dumps(dict(event='return',name=name,entry=entry,result=str(result),return_index=self.counts['returned']))+'\n');self.journal.flush()
  after=tuple(b.body() for b in buffers);ga=[b.guards().hex() for b in buffers]
  row.update(actual_result=str(result),after=[self.store.put(b) for b in after],guards_after=ga,model=detail)
  self.stream.write(json.dumps(row,sort_keys=True)+'\n');self.stream.flush()
  verify_observation(entry,before,views,result,after,gb,ga)
 def execute(self):
  for slot in (0,1):
   f,initial,commands=setup_spec(slot)
   roots={k:Buffer(f'domain{slot}/setup/'+k,v) for k,v in initial.items()}
   for index,(entry,keys,offsets) in enumerate(commands):
    views=tuple(dict(offset=o,length=n) for o,n in zip(offsets,OPS[entry][1],strict=True))
    self.call(f'domain{slot}/setup/{index}-{entry}','setup',slot,entry,[roots[k] for k in keys],views)
   assert roots['context'].body()==f['bound'] and roots['image'].body()==f['image']
  for row in cases.campaign():
   buffers=[Buffer(row['name']+'/'+str(i),b) for i,b in enumerate(row['bodies'])]
   views=tuple(dict(offset=0,length=n) for n in row['lengths'])
   self.call(row['name'],'case',row['slot'],row['entry'],buffers,views,row['category'])

 def anonymous_execute(self):
  for group in anonymous.groups():
   context=bytes(group['context'])
   assert not any(context[57344:57408])
   initial={'domain':context[40960:57344],'config':bytes(group['config']),'context':context}
   roots={key:Buffer(group['name']+'/setup/'+key,body) for key,body in initial.items()}
   for i,(entry,keys,offsets) in enumerate((
     ('owner_check',('domain','context'),(0,4096)),
     ('vm_check',('config','context'),(0,0)),
     ('bind',('config','context'),(0,0)))):
    views=tuple(dict(offset=o,length=n) for o,n in zip(offsets,OPS[entry][1],strict=True))
    self.call(group['name']+'/setup/'+str(i)+'-'+entry,'anonymous-setup',group['slot'],
      entry,[roots[key] for key in keys],views)
   for row in group['rows']:
    assert row['entry']=='plan' and row['bodies'][1]==roots['context'].body()
    buffers=[Buffer(row['name']+'/request',row['bodies'][0]),roots['context'],Buffer(row['name']+'/plan',row['bodies'][2])]
    views=tuple(dict(offset=0,length=n) for n in row['lengths'])
    self.call(row['name'],'anonymous',row['slot'],'plan',buffers,views,row['category'])

def design_summary():
 phases=Counter();entries=Counter();total=0
 for row in all_designed_calls():
  phases[row['phase']]+=1;entries[row['entry']]+=1;total+=1
 return dict(total_calls=total,phases=dict(phases),entries=dict(entries),
   initial_matrix=dict(planner_and_bind_cases=len(cases.campaign()),generation=1,active_bank=0,anonymous_book_empty=True),
   anonymous_matrix=dict(groups=len(anonymous.groups()),planner_cases=sum(len(g['rows']) for g in anonymous.groups()),
     state_origin='independent byte models; actual owner_check, vm_check and bind required before planner',
     allocator_or_commit_executed=False,physical_grant_qualified=False))

def observation_controls():
 """Four synthetic mutations test the comparison layer, with no native calls."""
 row=next(r for r in cases.campaign() if r['entry']=='plan' and r['name'].endswith('range-0-8-40004ff8'))
 views=tuple(dict(offset=0,length=n) for n in row['lengths'])
 result,after,_=expected(row['entry'],row['bodies'],views)
 controls=[]
 for name,changed_result,changed_after,guards in (
   ('wrong-return',result^1,after,['aa']),
   ('readonly-byte',result,(bytes([after[0][0]^1])+after[0][1:],*after[1:]),['aa']),
   ('output-byte',result,(*after[:-1],bytes([after[-1][0]^1])+after[-1][1:]),['aa']),
   ('canary-byte',result,after,['ab'])):
  rejected=False
  try:verify_observation(row['entry'],row['bodies'],views,changed_result,changed_after,['aa'],guards)
  except AssertionError:rejected=True
  assert rejected,name
  controls.append(dict(name=name,rejected=True,synthetic=True,new_native_calls=0))
 return controls
def replay(original):
 O=Path(original['output']).resolve();store_=Store(O,create=False);observed=[]
 expected_rows=iter(all_designed_calls());counts=Counter();allocation_history={}
 with lzma.open(O/'observations.jsonl.xz','rt',encoding='utf-8') as stream:
  for index,line in enumerate(stream):
   assert len(line)<=64000
   row=json.loads(line);planned=next(expected_rows)
   assert all(row[k]==planned[k] for k in ('name','phase','slot','entry'))
   assert row['export']==OPS[row['entry']][0] and row['views']==list(planned['views'])
   assert row['allocation_ids']==planned['allocation_ids']
   for name,allocation in zip(row['allocation_ids'],row['allocations'],strict=True):
    if name in allocation_history:assert allocation_history[name]==allocation
    else:allocation_history[name]=allocation
   guards=[hashlib.shake_256(('guard/'+name).encode()).digest(64).hex() for name in planned['allocation_ids']]
   assert row['guards_before']==row['guards_after']==guards
   spans=[]
   for allocation,view,body_ref,view_address in zip(row['allocations'],row['views'],row['before'],row['actual_view_addresses'],strict=True):
    address=int(allocation['address'],16);size=allocation['bytes']
    assert allocation['guard_bytes']==32 and size==body_ref['bytes']
    assert address>=32 and address+size+32<1<<64 and int(view_address,16)==address+view['offset']
    span=(address-32,address+size+32)
    assert all(span[1]<=lo or hi<=span[0] for lo,hi in spans);spans.append(span)
   before=tuple(store_.get(r) for r in row['before']);after=tuple(store_.get(r) for r in row['after'])
   assert before==planned['bodies']
   detail=verify_observation(row['entry'],before,row['views'],int(row['actual_result']),after,row['guards_before'],row['guards_after'])
   assert row['model']==detail
   wanted,_,_=expected(row['entry'],before,row['views']);assert row['expected_result']==str(wanted)
   counts[row['entry']]+=1;observed.append(row)
 assert next(expected_rows,None) is None
 journal=[json.loads(line) for line in (O/'calls.jsonl').read_text().splitlines()]
 assert len(journal)==2*len(observed)
 for index,row in enumerate(observed):
  a,b=journal[2*index:2*index+2]
  assert a==dict(event='begin',name=row['name'],entry=row['entry'],attempt=index+1)
  assert b==dict(event='return',name=row['name'],entry=row['entry'],result=row['actual_result'],return_index=index+1)
 assert original['calls']==dict(attempted=len(observed),returned=len(observed),entries=dict(counts))
 return dict(status='SAVED_OBSERVATIONS_PASS',original_returns=len(observed),entries=dict(counts),
   new_native_calls=0,new_library_loads=0,guest_executions=0,physical_access_qualified=False)


def load_boundary_controls(graph,O,report):
 """Real loader failures, with zero HIA entry calls in these controls."""
 records=[];parent=O/'load-controls';parent.mkdir()
 for kind in ('invalid-file','after-success'):
  directory=parent/kind;directory.mkdir()
  path=Path(graph['graph']['linked']['path'])
  if kind=='invalid-file':
   path=directory/'invalid.so';path.write_bytes(b'Not an ELF object\n')
  before={k:report[k] for k in ('library_load_attempts','new_library_loads','admitted_library_loads')}
  caught=None
  try:
   with frozen_library(path,directory,report,reject_after_load=(kind=='after-success')):
    raise AssertionError('negative loader control unexpectedly admitted')
  except OSError as error:
   assert kind=='invalid-file';caught=dict(type=type(error).__name__,message=str(error))
  except RuntimeError as error:
   assert kind=='after-success' and str(error)=='diagnostic rejection after actual CDLL success'
   caught=dict(type=type(error).__name__,message=str(error))
  assert caught is not None
  delta={k:report[k]-before[k] for k in before}
  wanted=dict(library_load_attempts=1,new_library_loads=int(kind=='after-success'),admitted_library_loads=0)
  assert delta==wanted
  row=dict(name=kind,exception=caught,before=before,after={k:report[k] for k in before},delta=delta,
    actual_native_calls=0,privileged_calls=0,guest_executions=0,invalid_file=identity(path) if kind=='invalid-file' else None)
  save(directory/'control.json',row);records.append(row)
 return records

def verify_load_controls(original):
 controls=original['load_controls'];assert len(controls)==2
 for i,name in enumerate(('invalid-file','after-success')):
  row=controls[i];assert row['name']==name
  wanted=dict(library_load_attempts=1,new_library_loads=i,admitted_library_loads=0)
  assert row['delta']==wanted and all(row['after'][k]-row['before'][k]==v for k,v in wanted.items())
  assert row['before']==dict(library_load_attempts=i,new_library_loads=0,admitted_library_loads=0)
  assert row['actual_native_calls']==row['privileged_calls']==row['guest_executions']==0
  if name=='invalid-file':assert checked(row['invalid_file'])==b'Not an ELF object\n' and row['exception']['type']=='OSError'
  else:assert row['exception']==dict(type='RuntimeError',message='diagnostic rejection after actual CDLL success')
 assert (original['library_load_attempts'],original['new_library_loads'],original['admitted_library_loads'])==(3,2,1)
 return dict(saved_controls=2,new_library_loads=0,new_native_calls=0)

def verify_artifacts(report):
 O=Path(report['output']).resolve()
 actual={str(p.relative_to(O)) for p in O.rglob('*') if p.is_file() and p!=O/'report.json'}
 assert actual==set(report['output_files'])
 for name,row in report['output_files'].items():
  assert not Path(name).is_absolute() and '..' not in Path(name).parts
  assert Path(row['path']).resolve()==O/name;checked(row)
def loaded_file_binding(graph,O):
 loaded=json.loads((O/'loaded-library.json').read_bytes())
 lib=Path(graph['graph']['linked']['path'])
 assert loaded['original']==identity(lib)
 text_address,text,symbols=elf_text(lib.read_bytes())
 assert checked(loaded['loaded_text'])==text
 wanted=fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL
 assert loaded['actual_seals']==loaded['required_seals']==wanted
 assert loaded['actual_write_rejection_errno']==errno.EPERM
 assert loaded['complete_file_readback'] is True and loaded['fd_open_during_calls'] is True
 return loaded
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 mode=parser.add_mutually_exclusive_group(required=True)
 mode.add_argument('--graph-report');mode.add_argument('--verify-only',metavar='ORIGINAL_REPORT')
 mode.add_argument('--source-only',action='store_true')
 parser.add_argument('--output',required=True)
 args=parser.parse_args();O=Path(args.output).resolve();O.mkdir(parents=True,exist_ok=False)
 counts=dict(attempted=0,returned=0,entries={})
 report=dict(schema=SCHEMA,status='RUNNING',output=str(O),calls=counts,new_hia_compiles=0,
   new_gate_calls=0,guest_executions=0,privileged_calls=0,physical_access_qualified=False,
   default_runtime_adopted=False,full_linux_acceptance='HOLD',python=sys.version,
   library_load_success_unit='successful ctypes.CDLL returns; mappings may be reused by the dynamic loader',
   argv=sys.argv,started_unix_ns=time.time_ns(),new_library_loads=0,library_load_attempts=0,admitted_library_loads=0)
 try:
  global AUDIT_PHASE
  if args.source_only:
   AUDIT_PHASE='source-only'
   sources=snapshot(O,False)
   report.update(mode='source-only',model=cases.source_checks(),anonymous_model=anonymous.source_checks(),design=design_summary(),
     observation_controls=observation_controls(),source_inputs=sources)
   verify_sources(sources,O)
  else:
   AUDIT_PHASE='graph-verification'
   import default_task_domain_usercopy_plan_v1_build_support as build
   if args.verify_only:
    original_path=Path(args.verify_only).resolve();original_raw=original_path.read_bytes();original=json.loads(original_raw)
    assert original['schema']==SCHEMA and original['status']=='PASS' and original['mode']=='native'
    verify_artifacts(original)
    assert original['design']==design_summary()
    graph_raw=checked(original['graph_report']);graph=json.loads(graph_raw);build.verify(graph)
    assert graph['status']=='COMPILED'
    verify_sources(original['source_inputs'],Path(original['output']))
    sources=snapshot(O)
    assert sources==original['source_inputs']
    loaded_file_binding(graph,Path(original['output']))
    replay_result=replay(original)
    report['load_control_replay']=verify_load_controls(original)
    report.update(mode='saved',original_report=identity(original_path),graph_report=original['graph_report'],
       source_inputs=sources,replay=replay_result,observation_controls=observation_controls())
    build.verify(graph)
    assert original_path.read_bytes()==original_raw and checked(original['graph_report'])==graph_raw
    verify_artifacts(original);verify_sources(sources,O)
   else:
    graph_path=Path(args.graph_report).resolve();graph_raw=graph_path.read_bytes();graph=json.loads(graph_raw)
    build.verify(graph);assert graph['status']=='COMPILED'
    sources=snapshot(O);report.update(mode='native',source_inputs=sources,graph_report=identity(graph_path),
       model=cases.source_checks(),anonymous_model=anonymous.source_checks(),design=design_summary(),
       observation_controls=observation_controls())
    save(O/'report.json',report)
    library=Path(graph['graph']['linked']['path']);AUDIT_PHASE='native'
    report['load_controls']=load_boundary_controls(graph,O,report)
    with frozen_library(library,O,report) as (functions,receipt):
     campaign=Campaign(O,functions,counts)
     try:
      campaign.execute()
      campaign.anonymous_execute()
     finally:campaign.close()
    assert counts['attempted']==counts['returned']==sum(counts['entries'].values())
    assert counts['returned']==report['design']['total_calls']
    AUDIT_PHASE='graph-verification'
    build.verify(graph);assert graph_path.read_bytes()==graph_raw
    verify_sources(sources,O);loaded_file_binding(graph,O)
  missing=sorted(PROJECT_READS-set(report['source_inputs']))
  assert not missing,missing
  report['source_audit']=dict(read_paths=sorted(PROJECT_READS),missing=missing,
     processes=PROCESS_EVENTS,native_library_events=NATIVE_EVENTS)
  report['status']='PASS'
 except BaseException as error:
  report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc(),
   source_audit=dict(read_paths=sorted(PROJECT_READS),processes=PROCESS_EVENTS,native_library_events=NATIVE_EVENTS))
  raise
 finally:
  AUDIT_PHASE='finalize'
  report['finished_unix_ns']=time.time_ns()
  report['output_files']={str(p.relative_to(O)):identity(p) for p in sorted(O.rglob('*')) if p.is_file() and p!=O/'report.json'}
  save(O/'report.json',report)
  print(json.dumps({k:report.get(k) for k in ('status','mode','calls','library_load_attempts','new_library_loads','admitted_library_loads','privileged_calls','guest_executions','physical_access_qualified','error')},sort_keys=True))
if __name__=='__main__':main()
