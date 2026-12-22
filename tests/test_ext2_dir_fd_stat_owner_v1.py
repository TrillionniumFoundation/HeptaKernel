#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary typed-directory fstat host calls and zero-execution saved replay."""
from __future__ import annotations
import argparse,ast,contextlib,ctypes,errno,fcntl,hashlib,json,lzma,os,stat,struct,sys,tempfile,time,traceback
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
PROJECT_READS=set();PROCESS_EVENTS=[];NATIVE_EVENTS=[]
AUDIT_PHASE='imports';ALLOWED_LIBRARY=None
def audit(event,args):
 if event=='open' and isinstance(args[0],(str,bytes)):
  path=Path(os.fsdecode(args[0])).resolve()
  if path.is_relative_to(ROOT) and path.is_file():PROJECT_READS.add(str(path.relative_to(ROOT)))
 if event=='subprocess.Popen':
  row=dict(executable=str(args[0]),argv=[str(x) for x in args[1]],phase=AUDIT_PHASE);PROCESS_EVENTS.append(row)
  assert AUDIT_PHASE=='graph-verification' and Path(args[0]).resolve()==Path('/usr/bin/objdump').resolve(),row
 if event=='ctypes.dlopen':
  row=dict(path=str(args[0]),phase=AUDIT_PHASE);NATIVE_EVENTS.append(row)
  assert AUDIT_PHASE=='native' and args[0]==ALLOWED_LIBRARY,row
sys.addaudithook(audit)
import ext2_dir_fd_stat_owner_v1_reference as reference
import ext2_dir_fd_stat_owner_v1_cases as cases
import ext2_dir_fd_owner_support as legacy
owner=reference.owner
SCHEMA='heptakernel.ext2-dir-fd-stat-owner-v1-host.v1'
MAX_BUFFER=32*1024*1024
OPS={name:(name,(0,reference.CONTEXT,reference.OUTPUT)) for name in reference.EXPORTS}
MODEL_PINS={
 'tests/ext2_dir_fd_stat_owner_v1_reference.py':(9971,'a4d2f82980552e573f9b4e8bf008657fed169ee1f2193de0a4e9952861ec7913'),
 'tests/ext2_dir_fd_stat_owner_v1_cases.py':(18075,'89931ce984711963fe4e119570baed6e37c42c9b5e1d12bc2fd35ec3dbc2d8db')}
MODEL_INPUTS=(
 'compatibility/native-ext2-dir-linear-fixture-lock.json',
 'compatibility/native-ext2-dir-snapshot-fixture-lock.json',
 'tests/ext2_dir_emit_batch_reference.py','tests/ext2_dir_fd_owner_reference.py',
 'tests/ext2_dir_fd_stat_owner_v1_cases.py','tests/ext2_dir_fd_stat_owner_v1_reference.py',
 'tests/ext2_dir_linear_reference.py','tests/ext2_dir_linear_support.py',
 'tests/ext2_dir_snapshot_support.py','tests/hia_link_scalar_support.py',
 'tests/hia_link_views_support.py','tests/linux_dirent64_batch_support.py',
 'tests/test_ext2_dir_snapshot.py','tests/test_hia_link_scalar.py',
 'tests/test_linux_dirent64_batch.py','tests/fixtures/ext2_dir_linear_images.tar.xz',
 'tests/fixtures/ext2_dir_snapshot_reference.tar.xz','tools/author_ext2_dir_linear.py',
 'tools/bootstrap_hia_kernel.py','tools/bootstrap_hia_link_scalar.py',
 'tools/bootstrap_hia_link_views.py','tools/hia_object_snapshot.py')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
 p=Path(path).resolve();raw=p.read_bytes()
 return dict(path=str(p),bytes=len(raw),sha256=sha(raw))
def save(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def progress(path,value):
 temp=Path(str(path)+'.new');save(temp,value);os.replace(temp,path)
def checked(row):
 raw=Path(row['path']).read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
 return raw
def oracle_binding():
 assert cases.reference is reference and cases.owner is owner and reference.owner is owner
 assert reference.expected.__globals__ is vars(reference) and reference.oracle.__globals__ is vars(reference)
 assert cases.check_case.__globals__ is vars(cases) and owner.oracle.__globals__ is vars(owner)
 assert tuple(reference.EXPORTS)==tuple(legacy.EXPORTS)==tuple(OPS)
 for name,(size,digest) in MODEL_PINS.items():
  raw=(ROOT/name).read_bytes();assert (len(raw),sha(raw))==(size,digest),name
 return dict(direct_models={name:identity(ROOT/name) for name in MODEL_PINS},
  complete_original_owner_oracle=identity(Path(owner.__file__)),
  independent_current_stat_reference=True,original_aliases_bound=True)
def source_paths(include_graph=True):
 paths=set(legacy.source_paths())|{Path(__file__),Path(cases.__file__),Path(reference.__file__),Path(owner.__file__)}
 paths.update(ROOT/name for name in MODEL_INPUTS)
 assert len(MODEL_INPUTS)==22
 if include_graph:
  import ext2_dir_fd_stat_owner_v1_build_support as build
  paths.add(Path(build.__file__));paths.update(build.source_paths())
 todo=list(paths);seen=set()
 while todo:
  path=todo.pop().resolve()
  if path in seen:continue
  assert path.is_relative_to(ROOT) and path.is_file(),path
  seen.add(path)
  if path.suffix!='.py':continue
  for node in ast.walk(ast.parse(path.read_bytes())):
   names=[a.name for a in node.names] if isinstance(node,ast.Import) else [node.module] if isinstance(node,ast.ImportFrom) and node.module else []
   for name in names:
    first=name.split('.')[0]
    if not include_graph and first=='ext2_dir_fd_stat_owner_v1_build_support':continue
    found=[base/(first+'.py') for base in (ROOT/'tests',ROOT/'tools',ROOT) if (base/(first+'.py')).is_file()]
    assert len(found)<=1,(name,found)
    todo.extend(p for p in found if p.resolve() not in seen)
 return sorted(seen)
def snapshot(output,include_graph=True):
 rows={}
 for path in source_paths(include_graph):
  name=path.relative_to(ROOT).as_posix();raw=path.read_bytes();dest=output/'inputs'/name
  dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
  assert path.read_bytes()==raw==dest.read_bytes()
  rows[name]=identity(path)
 return rows
def verify_sources(rows,output):
 for name,row in rows.items():
  assert not Path(name).is_absolute() and '..' not in Path(name).parts
  assert Path(row['path']).resolve()==ROOT/name
  assert checked(row)==(output/'inputs'/name).read_bytes()
 oracle_binding()
class Buffer:
 def __init__(self,name,body):
  assert len(body)<=MAX_BUFFER
  self.name=name;self.n=len(body);self.guard=hashlib.shake_256(('guard/'+name).encode()).digest(64)
  self.storage=ctypes.create_string_buffer(self.n+64)
  ctypes.memmove(ctypes.addressof(self.storage),self.guard[:32]+bytes(body)+self.guard[32:],self.n+64)
  self.address=ctypes.addressof(self.storage)+32
 def body(self):return self.storage.raw[32:-32]
 def guards(self):return self.storage.raw[:32]+self.storage.raw[-32:]
 def replace(self,body):
  assert len(body)==self.n and self.guards()==self.guard
  ctypes.memmove(self.address,body,self.n)
  assert self.body()==body and self.guards()==self.guard
 def ptr(self):return self.address
class Store:
 def __init__(self,root,create=True):
  self.root=Path(root);self.directory=self.root/'buffers'
  if create:self.directory.mkdir()
  else:assert self.directory.is_dir()
 def put(self,raw):
  raw=bytes(raw);assert len(raw)<=MAX_BUFFER
  digest=sha(raw);path=self.directory/(digest+'.xz')
  if not path.exists():path.write_bytes(lzma.compress(raw,preset=1))
  return dict(path='buffers/'+path.name,bytes=len(raw),sha256=digest,compressed=identity(path))
 def get(self,row):
  assert row['path']=='buffers/'+row['sha256']+'.xz' and 0<=row['bytes']<=MAX_BUFFER
  path=self.root/row['path'];assert Path(row['compressed']['path']).resolve()==path
  compressed=checked(row['compressed']);assert len(compressed)<=MAX_BUFFER+1048576
  decoder=lzma.LZMADecompressor();raw=decoder.decompress(compressed,max_length=MAX_BUFFER+1)
  assert decoder.eof and not decoder.unused_data and len(raw)==row['bytes'] and sha(raw)==row['sha256']
  return raw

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
def frozen_library(path,O,report,*,reject_after_load=False,export_names=None):
 original=Path(path).read_bytes();fd=os.memfd_create('ext2-dir-fd-stat-owner-v1',os.MFD_ALLOW_SEALING|os.MFD_CLOEXEC)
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
  assert len(bases)==1;base=bases.pop()
  bound_exports=list(OPS) if export_names is None else list(export_names)
  assert len(bound_exports)==len(set(bound_exports))
  for symbol in bound_exports:
   assert symbol in symbols and ctypes.cast(getattr(library,symbol),ctypes.c_void_p).value-symbols[symbol][0]==base
  loaded=ctypes.string_at(base+text_address,len(text))
  assert loaded==text
  (O/'loaded-text.bin').write_bytes(loaded)
  maps=[]
  for line in Path('/proc/self/maps').read_text().splitlines():
   fields=line.split();lo,hi=(int(x,16) for x in fields[0].split('-'))
   if lo<=base+text_address<hi:
    assert fields[1]=='r-xp' and base+text_address+len(text)<=hi and 'memfd:ext2-dir-fd-stat-owner-v1' in line
    maps.append(line)
  assert len(maps)==1
  receipt=dict(original=identity(path),fd=fd,sealed_path=sealed,actual_seals=actual,required_seals=wanted,
    actual_write_rejection_errno=denied,complete_file_readback=True,loaded_text=identity(O/'loaded-text.bin'),
    loaded_text_base=hex(base+text_address),mapped_text=maps,fd_open_during_calls=True,
    physical_addresses_dereferenced=False,bound_exports=bound_exports)
  save(O/'loaded-library.json',receipt)
  report['admitted_library_loads']+=1;save(Path(report['output'])/'report.json',report)
  yield functions,receipt
  assert os.pread(fd,len(original)+1,0)==original and Path(path).read_bytes()==original
  loaded_after=ctypes.string_at(base+text_address,len(text));assert loaded_after==text
  (O/'loaded-text-after.bin').write_bytes(loaded_after)
  receipt['loaded_text_after']=identity(O/'loaded-text-after.bin')
  receipt['complete_text_unchanged_after_calls']=True
  save(O/'loaded-library.json',receipt)
 finally:
  ALLOWED_LIBRARY=None
  os.close(fd)


def prepared(row,phase,allocation_ids=None,caller_context_before=None):
 row=dict(row);row['phase']=phase;row['identifier']=phase+'/'+row['name']
 row['allocation_ids']=allocation_ids or [row['identifier']+'/'+name for name in ('image','context','output')]
 row['caller_context_before']=caller_context_before
 return row
def static_cases(fixtures):
 for row in cases.legacy_cases():yield prepared(row,'legacy-model-state')
 for row in cases.selected_cases():yield prepared(row,'stat-model-state')
 for row in cases.real_cases(fixtures):yield prepared(row,'real-image-model-state')
def flow_specs(fixtures):
 synthetic=cases.synthetic_image()
 yield dict(name='synthetic-1024',image=synthetic['image'],directory=synthetic['directory'],
  inode=synthetic['inode'],origin='independent synthetic complete image')
 for fixture in fixtures:
  yield dict(name=fixture['name'],image=fixture['image'],directory=fixture['directory'],
   inode=fixture['inode'],origin='retained e2fsprogs complete image')
def flow_steps(inode):
 I,O,D=owner.EXPORTS;M=owner.MASK
 return (
  (I,0,0,0,0,0),(O,0,inode,524288,0,0),(D,5,0,M,M,0),
  (D,32,0,0,0,1),(D,5,1,M,M,0),(D,217,1,0,4096,None),
  (D,5,0,M,M,0),(D,8,0,0,1,None),(D,8,1,0,0,0),
  (D,5,1,M,M,0),(D,3,0,0,0,0),(D,5,0,M,M,-9),
  (D,5,1,M,M,0),(O,0,inode,0,0,0),(D,5,0,M,M,0),
  (D,217,1,0,24,None),(D,5,0,M,M,0),(D,3,1,0,0,0),
  (O,0,inode,0,0,1),(D,5,1,M,M,0),(D,3,0,0,0,0),
  (D,3,1,0,0,0),(D,5,1,M,M,-9),(O,0,inode,0,0,0),
  (D,5,0,M,M,0),(D,3,0,0,0,0))
def flow_case(spec,index,before):
 exported,nr,fd,argument,count,wanted=flow_steps(spec['inode'])[index]
 request=owner.request(before,nr,fd,argument,count)
 assert request[8:24]==before[8:24] and request[48:]==before[48:]
 row=owner.case(spec['name']+'/step-'+str(index).zfill(2),exported,spec['image'],spec['directory'],
  before_context=request,output=owner.poison(owner.OUTPUT,(211+13*index)&255),
  origin='persistent-allocation lifecycle input; source-only mode is a model')
 if wanted is not None:row['expected_return']=wanted&owner.MASK
 return prepared(row,'lifecycle',[spec['name']+'/'+name for name in ('image','context','output')],before)
def flow_check(index,after,track):
 assert owner.bound(after)
 state=owner.decode(after[owner.STATE:owner.STATE+owner.STATE_BYTES])
 fd,ofd=state['fd'],state['ofd']
 if index==1:
  assert fd[0][1]==1
  track['first_generation']=ofd[0][0]
 if index==3:assert fd[0][1]==fd[1][1]!=0
 if index==5:
  assert fd[0][1]==fd[1][1]!=0 and ofd[fd[0][1]-1][2]>0
  track['shared_cursor']=ofd[fd[0][1]-1][2]
 if index==8:assert ofd[fd[0][1]-1][2]==0
 if index==10:assert fd[0][1]==0 and fd[1][1]!=0
 if index==13:
  assert fd[0][1] and fd[1][1] and fd[0][1]!=fd[1][1]
  assert ofd[fd[0][1]-1][2]==0
 if index==15:assert ofd[fd[0][1]-1][2]==0 and ofd[fd[1][1]-1][2]>0
 if index==17:assert after[owner.ROWS:owner.ROWS+64]==bytes(64)
 if index==18:
  assert fd[1][1]==1 and ofd[0][0]>track['first_generation']
  track['reused_generation']=ofd[0][0]
 if index in (21,25):
  assert all(row[1]==0 for row in fd)
  assert after[owner.ROWS:owner.STATE]==bytes(owner.STATE-owner.ROWS)
 if index==23:assert fd[0][1]==1 and ofd[0][0]>track['reused_generation']


def designed_calls(fixtures):
 yield from static_cases(fixtures)
 for spec in flow_specs(fixtures):
  before=owner.context();track={}
  assert len(flow_steps(spec['inode']))==26
  for index in range(26):
   row=flow_case(spec,index,before);yield row
   result,before,output=cases.check_case(row);flow_check(index,before,track)
def model_checks(fixtures):
 changes=[];legacy_count=0
 for row in cases.legacy_cases():
  old=owner.expected(row);new=cases.check_case(row);legacy_count+=1
  if old!=new:
   assert old[0]==(-95&owner.MASK) and new[0]==0 and old[1]==new[1]==row['context']
   changes.append(row['name'])
 assert legacy_count==215 and changes==['route-directory-5']
 selected=cases.check_selected()
 assert (selected['cases'],selected['success'],selected['refusal'])==(120,46,74)
 phases=Counter();entries=Counter();results=Counter();names=[];stat_count=0
 for row in designed_calls(fixtures):
  result,context,output=cases.check_case(row)
  assert len(row['image'])<=MAX_BUFFER and len(context)==len(row['context']) and len(output)==len(row['output'])
  phases[row['phase']]+=1;entries[row['exported']]+=1;results[row['phase']+'/'+str(result)]+=1
  names.append(row['identifier'])
  if row['exported']==owner.DISPATCH and len(row['context'])==owner.CONTEXT and owner.get(row['context'])==5:
   stat_count+=1;assert context==row['context']
   if result==0:assert output[144:]==row['output'][144:]
   else:assert output==row['output']
 assert len(names)==len(set(names))==523
 assert dict(phases)=={'legacy-model-state':215,'stat-model-state':120,'real-image-model-state':6,'lifecycle':182}
 return dict(status='MODEL_CHECKS_PASS',calls=523,phases=dict(phases),entries=dict(entries),
  results=dict(results),nr5_calls=stat_count,legacy_oracle_changes=changes,selected=selected,
  lifecycle_groups=7,lifecycle_steps_each=26,model_execution_only=True,
  new_hia_compiles=0,new_native_calls=0,guest_executions=0)
def verify_observation(case,result,after,guards_before,guards_after):
 wanted,context,output=cases.check_case(case)
 assert result==wanted,dict(case=case['identifier'],actual=str(result),expected=str(wanted))
 assert tuple(after)==(case['image'],context,output),dict(case=case['identifier'],reason='full allocated buffer differs')
 assert guards_before==guards_after,dict(case=case['identifier'],reason='full guard differs')
 if case['exported']==owner.DISPATCH and len(case['context'])==owner.CONTEXT and owner.get(case['context'])==5:
  assert after[1]==case['context']
  if result==0:assert after[2][144:]==case['output'][144:]
  else:assert after[2]==case['output']
 return dict(expected_return=str(wanted),complete_image_readonly=True,complete_context_compared=True,complete_output_compared=True)
def observation_controls():
 case=prepared(next(iter(cases.selected_cases())),'synthetic-control')
 result,context,output=cases.check_case(case);assert result==0
 after=(case['image'],context,output);controls=[]
 def flip(raw,index):return raw[:index]+bytes([raw[index]^1])+raw[index+1:]
 for name,ret,changed,guards in (
  ('wrong-return',1,after,['aa']),
  ('nr5-context-byte',result,(after[0],flip(after[1],128),after[2]),['aa']),
  ('stat-mode-field',result,(after[0],after[1],flip(after[2],24)),['aa']),
  ('output-suffix-byte',result,(after[0],after[1],flip(after[2],144)),['aa']),
  ('allocation-guard',result,after,['ab'])):
  refused=False
  try:verify_observation(case,ret,changed,['aa'],guards)
  except AssertionError:refused=True
  assert refused,name
  controls.append(dict(name=name,rejected=True,synthetic=True,new_native_calls=0))
 return controls


class Campaign:
 def __init__(self,output,functions,counts):
  self.output=output;self.functions=functions;self.counts=counts;self.store=Store(output)
  self.journal=(output/'calls.jsonl').open('w')
  self.stream=lzma.open(output/'observations.jsonl.xz','wt',encoding='utf-8',preset=1)
  self.flows=[]
 def close(self):
  self.stream.close();self.journal.close()
 def call(self,case,buffers):
  before=tuple(b.body() for b in buffers)
  assert before==(case['image'],case['context'],case['output'])
  assert [b.name for b in buffers]==case['allocation_ids']
  spans=[(b.address-32,b.address+b.n+32) for b in buffers]
  assert all(b<=c or d<=a for i,(a,b) in enumerate(spans) for c,d in spans[i+1:])
  wanted,context,output=cases.check_case(case)
  gb=[b.guards().hex() for b in buffers];entry=case['exported']
  row=dict(identifier=case['identifier'],name=case['name'],phase=case['phase'],exported=entry,origin=case['origin'],
   before=[self.store.put(x) for x in before],expected_result=str(wanted),
   linear_return=None if case['linear_return'] is None else str(case['linear_return']),
   linear_payload=None if case['linear_payload'] is None else self.store.put(case['linear_payload']),
   caller_context_before=None if case['caller_context_before'] is None else self.store.put(case['caller_context_before']),
   caller_mutations={'context_ranges':[[0,8],[24,48]],'output_range':[0,owner.OUTPUT],'image_writes':False} if case['phase']=='lifecycle' else None,
   allocation_ids=[b.name for b in buffers],allocations=[dict(address=hex(b.address),bytes=b.n,guard_bytes=32) for b in buffers],
   actual_view_addresses=[hex(b.address) for b in buffers],guards_before=gb,
   state_origin=('model-established empty canonical input before native init' if entry==owner.INIT else 'actual retained native continuation') if case['phase']=='lifecycle' else 'independent model-established precondition')
  self.counts['attempted']+=1
  for key,value in (('attempted_entries',entry),('attempted_phases',case['phase'])):
   self.counts[key][value]=self.counts[key].get(value,0)+1
  self.journal.write(json.dumps(dict(event='begin',identifier=case['identifier'],exported=entry,attempt=self.counts['attempted']))+'\n');self.journal.flush()
  progress(self.output/'call-progress.json',dict(status='AT_CALL_BOUNDARY',calls=self.counts))
  argv=[]
  for b in buffers:argv.extend((b.ptr(),b.n))
  result=int(self.functions[entry](*argv))
  self.counts['returned']+=1
  for key,value in (('entries',entry),('phases',case['phase'])):
   self.counts[key][value]=self.counts[key].get(value,0)+1
  self.journal.write(json.dumps(dict(event='return',identifier=case['identifier'],exported=entry,result=str(result),return_index=self.counts['returned']))+'\n');self.journal.flush()
  after=tuple(b.body() for b in buffers);ga=[b.guards().hex() for b in buffers]
  row.update(actual_result=str(result),after=[self.store.put(x) for x in after],guards_after=ga)
  self.stream.write(json.dumps(row,sort_keys=True)+'\n');self.stream.flush()
  progress(self.output/'call-progress.json',dict(status='RETURNED',calls=self.counts))
  verify_observation(case,result,after,gb,ga)
  return result,after
 def execute(self,fixtures):
  for case in static_cases(fixtures):
   buffers=[Buffer(name,raw) for name,raw in zip(case['allocation_ids'],(case['image'],case['context'],case['output']),strict=True)]
   self.call(case,buffers)
  for spec in flow_specs(fixtures):
   buffers=[Buffer(spec['name']+'/image',spec['image']),Buffer(spec['name']+'/context',owner.context()),
    Buffer(spec['name']+'/output',owner.poison(owner.OUTPUT,211))]
   allocation=[dict(address=hex(b.address),bytes=b.n) for b in buffers]
   track={};steps=[]
   for index in range(26):
    actual_before=buffers[1].body()
    case=flow_case(spec,index,actual_before)
    buffers[1].replace(case['context']);buffers[2].replace(case['output'])
    assert buffers[0].body()==spec['image']
    result,after=self.call(case,buffers)
    assert [dict(address=hex(b.address),bytes=b.n) for b in buffers]==allocation
    flow_check(index,after[1],track)
    steps.append(dict(identifier=case['identifier'],result=str(result),context_sha256=sha(after[1])))
   self.flows.append(dict(name=spec['name'],image_origin=spec['origin'],image_sha256=sha(spec['image']),
    actual_native_calls=26,retained_allocations=allocation,steps=steps,checks=track,
    initial_canonical_bytes_model_established=True,init_and_opens_actually_called=True,
    physical_grant_qualified=False,final_bindings_reclaimed=True))


def replay(original,fixtures):
 output=Path(original['output']).resolve();store_=Store(output,create=False)
 expected_rows=iter(designed_calls(fixtures));entries=Counter();phases=Counter()
 allocations={};observed=[];flow_rows={}
 with lzma.open(output/'observations.jsonl.xz','rt',encoding='utf-8') as stream:
  for index,line in enumerate(stream):
   assert len(line)<=64000
   row=json.loads(line);case=next(expected_rows)
   for key in ('identifier','name','phase','exported','origin','allocation_ids'):assert row[key]==case[key],key
   assert row['linear_return']==(None if case['linear_return'] is None else str(case['linear_return']))
   if case['linear_payload'] is None:assert row['linear_payload'] is None
   else:assert store_.get(row['linear_payload'])==case['linear_payload']
   if case['caller_context_before'] is None:
    assert row['caller_context_before'] is None and row['caller_mutations'] is None
   else:
    assert store_.get(row['caller_context_before'])==case['caller_context_before']
    assert row['caller_mutations']==dict(context_ranges=[[0,8],[24,48]],output_range=[0,owner.OUTPUT],image_writes=False)
   expected_origin=('model-established empty canonical input before native init' if case['exported']==owner.INIT else 'actual retained native continuation') if case['phase']=='lifecycle' else 'independent model-established precondition'
   assert row['state_origin']==expected_origin
   assert len(row['allocations'])==len(row['before'])==len(row['after'])==len(row['actual_view_addresses'])==3
   guards=[hashlib.shake_256(('guard/'+name).encode()).digest(64).hex() for name in case['allocation_ids']]
   assert row['guards_before']==row['guards_after']==guards
   spans=[]
   for name,allocation,ref,address in zip(row['allocation_ids'],row['allocations'],row['before'],row['actual_view_addresses'],strict=True):
    if name in allocations:assert allocations[name]==allocation
    else:allocations[name]=allocation
    at=int(allocation['address'],16);size=allocation['bytes']
    assert allocation['guard_bytes']==32 and size==ref['bytes'] and 0<=size<=MAX_BUFFER
    assert at>=32 and at+size+32<1<<64 and int(address,16)==at
    span=(at-32,at+size+32);assert all(span[1]<=lo or hi<=span[0] for lo,hi in spans);spans.append(span)
   before=tuple(store_.get(ref) for ref in row['before']);after=tuple(store_.get(ref) for ref in row['after'])
   assert before==(case['image'],case['context'],case['output'])
   result=int(row['actual_result'])
   verify_observation(case,result,after,row['guards_before'],row['guards_after'])
   assert row['expected_result']==str(cases.check_case(case)[0])
   if case['phase']=='lifecycle':
    name=case['allocation_ids'][0][:-6]
    rows=flow_rows.setdefault(name,[])
    if rows:assert rows[-1]['after_context']==case['caller_context_before']
    rows.append(dict(row=row,after_context=after[1]))
   entries[case['exported']]+=1;phases[case['phase']]+=1;observed.append(row)
 assert next(expected_rows,None) is None
 assert len(observed)==523
 journal=[json.loads(line) for line in (output/'calls.jsonl').read_text().splitlines()]
 assert len(journal)==2*len(observed)
 for index,row in enumerate(observed):
  a,b=journal[2*index:2*index+2]
  assert a==dict(event='begin',identifier=row['identifier'],exported=row['exported'],attempt=index+1)
  assert b==dict(event='return',identifier=row['identifier'],exported=row['exported'],result=row['actual_result'],return_index=index+1)
 counts=dict(attempted=523,returned=523,entries=dict(entries),attempted_entries=dict(entries),
  phases=dict(phases),attempted_phases=dict(phases))
 assert original['calls']==counts
 assert json.loads((output/'call-progress.json').read_bytes())==dict(status='RETURNED',calls=counts)
 expected_flows=[]
 for spec in flow_specs(fixtures):
  rows=flow_rows[spec['name']];assert len(rows)==26
  track={};steps=[]
  for index,value in enumerate(rows):
   row=value['row'];after=value['after_context'];flow_check(index,after,track)
   steps.append(dict(identifier=row['identifier'],result=row['actual_result'],context_sha256=sha(after)))
  allocation=[dict(address=r['address'],bytes=r['bytes']) for r in rows[0]['row']['allocations']]
  expected_flows.append(dict(name=spec['name'],image_origin=spec['origin'],image_sha256=sha(spec['image']),
   actual_native_calls=26,retained_allocations=allocation,steps=steps,checks=track,
   initial_canonical_bytes_model_established=True,init_and_opens_actually_called=True,
   physical_grant_qualified=False,final_bindings_reclaimed=True))
 assert original['lifecycle']==expected_flows
 return dict(status='SAVED_OBSERVATIONS_PASS',original_returns=523,phases=dict(phases),entries=dict(entries),
  retained_allocation_flows=7,all_full_buffers_and_guards=True,new_native_calls=0,
  new_library_loads=0,new_compiler_processes=0,privileged_calls=0,guest_executions=0)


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
 assert loaded['bound_exports']==graph['binding']['composition']['exports']
 text_address,text,symbols=elf_text(lib.read_bytes())
 assert checked(loaded['loaded_text'])==checked(loaded['loaded_text_after'])==text
 assert loaded['complete_text_unchanged_after_calls'] is True
 wanted=fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL
 assert loaded['actual_seals']==loaded['required_seals']==wanted
 assert loaded['actual_write_rejection_errno']==errno.EPERM
 assert loaded['complete_file_readback'] is True and loaded['fd_open_during_calls'] is True
 return loaded

def private_temporary_directory():
 raw=os.environ.get('TMPDIR');assert raw,'Explicit private TMPDIR required'
 directory=Path(raw)
 assert directory.is_absolute() and directory.resolve()==directory
 st=directory.stat()
 assert stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and st.st_mode&0o077==0
 assert Path(tempfile.gettempdir()).resolve()==directory
 return dict(path=str(directory),mode=oct(st.st_mode&0o777),uid=st.st_uid,
  tempfile_resolved=str(Path(tempfile.gettempdir()).resolve()),explicit_private_directory=True)

def qualification():
 return dict(total_native_calls=523,phases={'legacy-model-state':215,'stat-model-state':120,
  'real-image-model-state':6,'lifecycle':182},actual_retained_allocation_flows=7,
  native_steps_per_flow=26,stat_output_prefix_bytes=144,required_output_root_bytes=4096,
  complete_context_bytes=1336192,actual_init_and_open_credit='only seven lifecycle sequences',
  selected_preconditions='independent model-established states, including terminal generations',
  synthetic_comparison_controls=5,actual_negative_loader_controls=2,
  ordinary_only=True,physical_grants_or_allocator_transitions_qualified=False,
  actual_usercopy_or_syscall_capture_qualified=False,guest_executions=0,
  default_runtime_adopted=False,full_linux_acceptance='HOLD')


def main():
 parser=argparse.ArgumentParser(description=__doc__)
 mode=parser.add_mutually_exclusive_group(required=True)
 mode.add_argument('--graph-report');mode.add_argument('--verify-only',metavar='ORIGINAL_REPORT')
 mode.add_argument('--source-only',action='store_true')
 parser.add_argument('--output',required=True)
 args=parser.parse_args();O=Path(args.output).resolve()
 assert not O.is_relative_to(ROOT),'Output must not modify the source tree'
 O.mkdir(parents=True,exist_ok=False,mode=0o700)
 counts=dict(attempted=0,returned=0,entries={},attempted_entries={},phases={},attempted_phases={})
 report=dict(schema=SCHEMA,status='RUNNING',output=str(O),calls=counts,new_hia_compiles=0,
  new_gate_calls=0,guest_executions=0,privileged_calls=0,physical_access_qualified=False,
  default_runtime_adopted=False,full_linux_acceptance='HOLD',python=sys.version,
  library_load_success_unit='successful ctypes.CDLL returns; mappings may be reused by the dynamic loader',
  argv=sys.argv,started_unix_ns=time.time_ns(),new_library_loads=0,library_load_attempts=0,admitted_library_loads=0,
  calls_finalized=False,qualification=qualification())
 try:
  global AUDIT_PHASE
  report['private_temporary_directory']=private_temporary_directory()
  if args.source_only:
   AUDIT_PHASE='source-only'
   sources=snapshot(O)
   fixtures,provenance=legacy.linear.image_reference();assert len(fixtures)==6
   report.update(mode='source-only',model=model_checks(fixtures),fixture_provenance=provenance,
    oracle_binding=oracle_binding(),observation_controls=observation_controls(),source_inputs=sources)
   verify_sources(sources,O)
   assert not PROCESS_EVENTS and not NATIVE_EVENTS
  else:
   AUDIT_PHASE='graph-verification'
   import ext2_dir_fd_stat_owner_v1_build_support as build
   if args.verify_only:
    original_path=Path(args.verify_only).resolve();original_raw=original_path.read_bytes();original=json.loads(original_raw)
    assert original['schema']==SCHEMA and original['status']=='PASS' and original['mode']=='native'
    assert original['qualification']==qualification() and original['calls_finalized'] is True
    verify_artifacts(original)
    graph_raw=checked(original['graph_report']);graph=json.loads(graph_raw);build.verify(graph)
    assert graph['status']=='COMPILED'
    verify_sources(original['source_inputs'],Path(original['output']))
    sources=snapshot(O);assert sources==original['source_inputs']
    fixtures,provenance=legacy.linear.image_reference();assert len(fixtures)==6
    assert provenance==original['fixture_provenance']
    model_result=model_checks(fixtures);assert model_result==original['model']
    assert oracle_binding()==original['oracle_binding']
    loaded_file_binding(graph,Path(original['output']))
    replay_result=replay(original,fixtures)
    report['load_control_replay']=verify_load_controls(original)
    report.update(mode='saved',original_report=identity(original_path),graph_report=original['graph_report'],
     source_inputs=sources,replay=replay_result,model=model_result,fixture_provenance=provenance,
     oracle_binding=oracle_binding(),observation_controls=observation_controls())
    build.verify(graph)
    assert original_path.read_bytes()==original_raw and checked(original['graph_report'])==graph_raw
    verify_artifacts(original);verify_sources(sources,O)
    assert not NATIVE_EVENTS

   else:
    graph_path=Path(args.graph_report).resolve();graph_raw=graph_path.read_bytes();graph=json.loads(graph_raw)
    build.verify(graph);assert graph['status']=='COMPILED'
    sources=snapshot(O)
    fixtures,provenance=legacy.linear.image_reference();assert len(fixtures)==6
    report.update(mode='native',source_inputs=sources,graph_report=identity(graph_path),
     fixture_provenance=provenance,oracle_binding=oracle_binding(),model=model_checks(fixtures),
     observation_controls=observation_controls())
    save(O/'report.json',report)
    library=Path(graph['graph']['linked']['path']);AUDIT_PHASE='native'
    report['load_controls']=load_boundary_controls(graph,O,report)
    exports=graph['binding']['composition']['exports']
    assert exports==list(name for role in build.LINK_ORDER for name in build.ROLE_EXPORTS[role]) and len(exports)==7
    with frozen_library(library,O,report,export_names=exports) as (functions,receipt):
     campaign=Campaign(O,functions,counts);report['lifecycle']=campaign.flows
     try:campaign.execute(fixtures)
     finally:campaign.close()
    report['calls_finalized']=True
    assert counts['attempted']==counts['returned']==sum(counts['entries'].values())==523
    assert counts['attempted_entries']==counts['entries']==report['model']['entries']
    assert counts['attempted_phases']==counts['phases']==report['model']['phases']
    assert len(report['lifecycle'])==7
    verify_load_controls(report)
    assert len(NATIVE_EVENTS)==3
    AUDIT_PHASE='graph-verification'
    build.verify(graph);assert graph_path.read_bytes()==graph_raw
    verify_sources(sources,O);loaded_file_binding(graph,O)
   assert len(PROCESS_EVENTS)==2
  report['calls_finalized']=True
  missing=sorted(PROJECT_READS-set(report['source_inputs']));assert not missing,missing
  assert set(MODEL_INPUTS)<=set(report['source_inputs'])
  report['source_audit']=dict(read_paths=sorted(PROJECT_READS),declared_inputs=len(report['source_inputs']),missing=missing,
   processes=PROCESS_EVENTS,native_library_events=NATIVE_EVENTS,
   project_reads_include_full_input_snapshot=True,explicit_model_input_count=22)
  report['new_decoder_processes']=len(PROCESS_EVENTS)
  report['status']='PASS'
 except BaseException as error:
  report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc(),
   source_audit=dict(read_paths=sorted(PROJECT_READS),processes=PROCESS_EVENTS,native_library_events=NATIVE_EVENTS))
  raise
 finally:
  AUDIT_PHASE='finalize';report['finished_unix_ns']=time.time_ns()
  report['output_files']={str(p.relative_to(O)):identity(p) for p in sorted(O.rglob('*')) if p.is_file() and p!=O/'report.json'}
  save(O/'report.json',report)
  print(json.dumps({k:report.get(k) for k in ('status','mode','calls','library_load_attempts','new_library_loads',
   'admitted_library_loads','privileged_calls','guest_executions','physical_access_qualified','error')},sort_keys=True))
if __name__=='__main__':main()
