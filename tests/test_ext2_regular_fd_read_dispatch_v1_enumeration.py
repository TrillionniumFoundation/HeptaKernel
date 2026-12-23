#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary versioned dispatcher: 1669 retained matrix + 135 error vectors."""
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
 if event in ('os.system','os.fork','os.forkpty','pty.spawn') or event.startswith(('os.exec','os.spawn','os.posix_spawn')):
  row=dict(forbidden_execution_event=event,phase=AUDIT_PHASE);PROCESS_EVENTS.append(row);raise AssertionError(row)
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
import ext2_dir_fd_stat_owner_v1_enumeration_reference as reference
import ext2_dir_fd_stat_owner_v1_enumeration_cases as cases
import ext2_dir_fd_owner_support as legacy
import ext2_dir_owned_enumeration_support as enumeration_support
import test_ext2_dir_owned_enumeration as original_enumeration
import ext2_regular_fd_read_dispatch_v1_enumeration_reference as regular_model
owner=reference.fd
en=reference.enum_model
SCHEMA='heptakernel.ext2-regular-fd-read-dispatch-v1-enumeration-host.v1'
MAX_BUFFER=32*1024*1024
OPS={name:(name,(0,1,3)) for name in owner.EXPORTS}
OPS.update({name:(name,(0,1,2)) for name in (reference.PROBE,reference.REPLAY)})
OPS[regular_model.REGULAR_OPEN]=(regular_model.REGULAR_OPEN,(0,1,3))
MODEL_PINS={
 'tests/ext2_dir_fd_stat_owner_v1_enumeration_reference.py':(6747,'666d33aa03d85e478cd499c097f7e40ebdf6518a910965a3fa78d747ab20ca75'),
 'tests/ext2_dir_fd_stat_owner_v1_enumeration_cases.py':(14885,'5f6bd9f9403648d08bb8fb05300a1a14c465d51764bf3ab571083cb4109369df'),
 'tests/ext2_dir_fd_stat_owner_v1_reference.py':(9971,'a4d2f82980552e573f9b4e8bf008657fed169ee1f2193de0a4e9952861ec7913'),
 'tests/ext2_dir_fd_stat_owner_v1_cases.py':(18075,'89931ce984711963fe4e119570baed6e37c42c9b5e1d12bc2fd35ec3dbc2d8db'),
 'tests/ext2_dir_owned_enumeration_reference.py':(10068,'b0a78e8dedac22a3baa058a42cae1613c0bfc99a351e7bf3435f4bdc1c7f3f18'),
 'tests/test_ext2_dir_owned_enumeration.py':(26025,'c2dcaaf23af6f85b665274e6f00b8cf57bb5032c51ea24f1bcdbc31f6510349f')}
MODEL_PINS.update({
 'tests/ext2_regular_fd_stat_owner_stack_v1_enumeration_reference.py':(7702,'f26fdedacc7161ff5308000a17637cbf79d7fd6c5b9052486b167798da98106f'),
 'tests/ext2_regular_fd_stat_owner_v1_reference.py':(8937,'c051527846fd17c2da516967be37d13d980152e694959d808d5bed4a32580c22'),
 'tests/ext2_regular_fd_stat_owner_v1_cases.py':(19875,'c0ddc5d0b194858a8a965cc9db75a5b4a1b4ec64575d64140f8ac3af7bec8de4'),
 'src/ext2_regular_fd_stat_owner_v1.hepta':(234822,'ffd62cbb5e5d63e9dd520fe45ff160584263430aa0aa3252f22de1b06495c7f2'),
 'compatibility/native-ext2-regular-fd-stat-owner-v1-abi.json':(25982,'1595abf6bcfa847dca9b601b68eca9c52a75865c813c98b61166592949397f1e'),
 'tools/author_ext2_regular_fd_stat_owner_v1.py':(23513,'25498f8f8c71954db1cf93c965902a25f249351a29fe9ea33090d5b5bb6b78e1')})
MODEL_PINS.update({
 "compatibility/native-ext2-regular-fd-seek-owner-v1-abi.json":(35270,"be688ef3a0a9fcb013328013e8ee621e10d74603fa690e404391dfc0e56844d8"),
 "src/ext2_regular_fd_seek_owner_v1.hepta":(243836,"4c77c5aa56652cb1a5611ed6b60e9b3218b953147a718ad336d9a8796c4d6b30"),
 "tests/ext2_regular_fd_seek_owner_v1_cases.py":(9078,"41f90499eaba151854df018fafb661fa4618ba98759c7a050d0d34628e631a54"),
 "tests/ext2_regular_fd_seek_owner_v1_enumeration_reference.py":(10540,"4b1297b825f5b846deb7fee21deab610e39d3738d22e93c74f0651b3cf4cd8c3"),
 "tests/ext2_regular_fd_seek_owner_v1_reference.py":(4509,"3d93998ea13629c1a20fcc468198bd73eaef1fb3b60228858faffa55128bc762"),
 "tools/author_ext2_regular_fd_seek_owner_v1.py":(18570,"072079040c05fb08529fcb756492e7fed2754f60edaa4fe5eb4edd034f0c8229"),
})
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
 'tools/bootstrap_hia_link_views.py','tools/hia_object_snapshot.py',
 'tests/ext2_dir_fd_stat_owner_v1_enumeration_reference.py',
 'tests/ext2_dir_fd_stat_owner_v1_enumeration_cases.py','tests/ext2_dir_owned_enumeration_reference.py')
MODEL_INPUTS+=(
 'tests/ext2_regular_fd_stat_owner_stack_v1_enumeration_reference.py',
 'tests/ext2_regular_fd_stat_owner_v1_reference.py','tests/ext2_regular_fd_stat_owner_v1_cases.py',
 'src/ext2_regular_fd_stat_owner_v1.hepta','compatibility/native-ext2-regular-fd-stat-owner-v1-abi.json',
 'tools/author_ext2_regular_fd_stat_owner_v1.py')
MODEL_INPUTS+=(
 "compatibility/native-ext2-regular-fd-seek-owner-v1-abi.json",
 "src/ext2_regular_fd_seek_owner_v1.hepta",
 "tests/ext2_regular_fd_seek_owner_v1_cases.py",
 "tests/ext2_regular_fd_seek_owner_v1_enumeration_reference.py",
 "tests/ext2_regular_fd_seek_owner_v1_reference.py",
 "tools/author_ext2_regular_fd_seek_owner_v1.py",
)
MODEL_PINS.update({
 "src/ext2_regular_read_owner_v1.hepta":(75550,"9905764937b4d5d82dd823ee60f6314b06d43b11b7885a527c838b4bf55ca2f0"),
 "tests/ext2_regular_read_owner_v1_reference.py":(7914,"9fabd36f5cfc09723c8e3f8fa7e796788ff2f7bbf8f7411a321fa7e73da3b201"),
 "tests/ext2_regular_read_owner_v1_cases.py":(29176,"7d04f8f3d78ca80476f36c7518ebc29b8a768bce20c81715d44e815f0a300a74"),
 "compatibility/native-ext2-regular-read-owner-v1-abi.json":(11825,"e1d4e1b18b74e2b5881f7a4357b1a27a68446cd4ea6503280ede9228d95118a6"),
 "tools/author_ext2_regular_read_owner_v1.py":(15898,"bebdd0d0721834deba84088ad5280fec177d6ba5643cfc80671708290c2fc3b0"),
 "tests/ext2_regular_read_owner_v1_enumeration_reference.py":(9752,"2713ab01077162ed674a1fd165cc8e1af2391a35e3b49459f669b56bae47f1be"),
})
MODEL_INPUTS+=(
 "src/ext2_regular_read_owner_v1.hepta",
 "tests/ext2_regular_read_owner_v1_reference.py",
 "tests/ext2_regular_read_owner_v1_cases.py",
 "compatibility/native-ext2-regular-read-owner-v1-abi.json",
 "tools/author_ext2_regular_read_owner_v1.py",
 "tests/ext2_regular_read_owner_v1_enumeration_reference.py",
)
MODEL_PINS.update({
 "tests/ext2_regular_fd_read_dispatch_v1_reference.py":(3959,"c375e05949a6009755da5dc4b2fbb1d6df7dc5732b06e6bcedd476d5c35b2db0"),
 "tests/ext2_regular_fd_read_dispatch_v1_cases.py":(9687,"83f65f75206c3d6f9466c48b410ce011c690e7af084a18eb840edb95655987ff"),
 "tests/test_ext2_regular_fd_read_dispatch_v1_models.py":(8758,"41f49cd61679e7ca16c61541e3f4150a1524c8e86297ce8dc5f16f440c2d3ed2"),
 "tests/test_author_ext2_regular_fd_read_dispatch_v1.py":(21531,"6bc89a5c0612dc88d3d978cc569d0325e32fdcf56e218887deeee124eebadc8c"),
 "src/ext2_regular_fd_read_dispatch_v1.hepta":(244244,"cbd2fa3b503fddd0278d0bdd59b3346485f2ce3105662cd8fef533b61ff2c302"),
 "compatibility/native-ext2-regular-fd-read-dispatch-v1-abi.json":(42214,"e260b7a3944c254d020fc76aa10b74ea26931a67bc38ce56a4c9b2459a305085"),
 "tools/author_ext2_regular_fd_read_dispatch_v1.py":(15039,"016f64d3d0eb295d806ff00bacee0bbd0e95196b059c23507b952ec0cdb62dc7"),
 "docs/native-ext2-regular-fd-read-dispatch-v1.md":(7327,"dd6185ae16ff960737a736fd0717a2b16868fac43dbdbd7305a7c5559b8a6d70"),
 "tests/test_ext2_regular_read_owner_v1_enumeration.py":(73879,"7d393b8c6d7c438282cbbfb823499e2d793c005a4e49fe34bba3c14f945b2fc8"),
 "tests/ext2_regular_fd_read_dispatch_v1_enumeration_reference.py":(13254,"cfc67231d575c8c142d7cd52b98668791767010b6588e52415af4f8c80007f04"),
 "tests/ext2_regular_fd_read_dispatch_v1_native_cases.py":(10849,"65a2d4fe1b5582fe23d6d45aea88d6d0a1003945ce92cd046b9a237d5959f5dc"),
})
MODEL_INPUTS+=(
 "tests/ext2_regular_fd_read_dispatch_v1_reference.py",
 "tests/ext2_regular_fd_read_dispatch_v1_cases.py",
 "tests/test_ext2_regular_fd_read_dispatch_v1_models.py",
 "tests/test_author_ext2_regular_fd_read_dispatch_v1.py",
 "src/ext2_regular_fd_read_dispatch_v1.hepta",
 "compatibility/native-ext2-regular-fd-read-dispatch-v1-abi.json",
 "tools/author_ext2_regular_fd_read_dispatch_v1.py",
 "docs/native-ext2-regular-fd-read-dispatch-v1.md",
 "tests/test_ext2_regular_read_owner_v1_enumeration.py",
 "tests/ext2_regular_fd_read_dispatch_v1_enumeration_reference.py",
 "tests/ext2_regular_fd_read_dispatch_v1_native_cases.py",
)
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
 assert cases.reference is reference and cases.fd is owner and cases.en is en
 assert original_enumeration.reference is en and original_enumeration.fd is owner
 assert original_enumeration.native is enumeration_support
 assert original_enumeration.fixture_cases.__globals__ is vars(original_enumeration)
 assert reference.fd is owner and reference.stat_model.owner is owner and en.fd is owner
 assert cases.stat_cases.reference is reference.stat_model
 assert reference.expected.__globals__ is vars(reference) and cases.validate_row.__globals__ is vars(cases)
 assert en.expected.__globals__ is vars(en) and owner.oracle.__globals__ is vars(owner)
 assert tuple(reference.EXPORTS)==tuple(x for x in OPS if x!=regular_model.REGULAR_OPEN) and tuple(owner.EXPORTS)==tuple(legacy.EXPORTS)
 assert regular_model.directory is reference and regular_model.fd is owner
 assert regular_model.regular.previous.previous is reference.stat_model
 assert regular_model.cases.reference is regular_model.regular.previous
 assert regular_model.seek_cases.reference is regular_model.regular and regular_model.seek_cases.previous_cases is regular_model.cases
 regular_model.binding()
 for name,(size,digest) in MODEL_PINS.items():
  raw=(ROOT/name).read_bytes();assert (len(raw),sha(raw))==(size,digest),name
 return dict(direct_models={name:identity(ROOT/name) for name in MODEL_PINS},
  complete_original_owner_oracle=identity(Path(owner.__file__)),
  unchanged_stat_and_enumeration_model_aliases_bound=True,
  regular_owner_model_contract=regular_model.binding(),
  copy_completion_is_scripted_protocol_input=True,actual_usercopy_qualified=False)
def source_paths(include_graph=True):
 paths=set(legacy.source_paths())|set(enumeration_support.source_paths())|{Path(__file__),Path(cases.__file__),Path(reference.__file__),Path(owner.__file__)}
 paths.update(ROOT/name for name in MODEL_INPUTS)
 assert len(MODEL_INPUTS)==54
 if include_graph:
  import ext2_regular_fd_read_dispatch_v1_enumeration_build_support as build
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
    if not include_graph and first=='ext2_regular_fd_read_dispatch_v1_enumeration_build_support':continue
    found=[base/(first+'.py') for base in (ROOT/'tests',ROOT/'tools',ROOT) if (base/(first+'.py')).is_file()]
    assert len(found)<=1,(name,found)
    todo.extend(p for p in found if p.resolve() not in seen)
 return sorted(seen)
def snapshot(output,include_graph=True):
 rows={}
 for path in source_paths(include_graph):
  name=path.relative_to(ROOT).as_posix();raw=path.read_bytes();dest=output/'inputs'/name
  source_mode=path.stat().st_mode&0o777
  dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw);dest.chmod(source_mode)
  assert path.read_bytes()==raw==dest.read_bytes()
  assert path.stat().st_mode&0o777==dest.stat().st_mode&0o777==source_mode
  rows[name]=dict(identity(path),mode=source_mode)
 return rows
def verify_sources(rows,output):
 for name,row in rows.items():
  assert not Path(name).is_absolute() and '..' not in Path(name).parts
  assert Path(row['path']).resolve()==ROOT/name
  snapshot_path=output/'inputs'/name
  assert checked(row)==snapshot_path.read_bytes()
  assert (ROOT/name).stat().st_mode&0o777==snapshot_path.stat().st_mode&0o777==row['mode']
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
 def patch(self,offset,body):
  assert 0<=offset<=self.n-len(body) and self.guards()==self.guard
  ctypes.memmove(self.address+offset,body,len(body))
  assert self.body()[offset:offset+len(body)]==body and self.guards()==self.guard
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
 original=Path(path).read_bytes();fd=os.memfd_create('ext2-dir-fd-stat-enumeration-v1',os.MFD_ALLOW_SEALING|os.MFD_CLOEXEC)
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
    assert fields[1]=='r-xp' and base+text_address+len(text)<=hi and 'memfd:ext2-dir-fd-stat-enumeration-v1' in line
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


def identifier(row):
 return row['scenario']+'/step-'+str(row['index']).zfill(3)+'/'+row['name']
def allocation_names(scenario):
 return [scenario+'/'+name for name in reference.BUFFER_NAMES]
def directory_caller_input(before,row):
 assert row['kind']=='call' and row['exported'] in OPS
 assert tuple(before)==row['before']
 assert len(before)==4 and tuple(map(len,before[1:]))==(reference.CONTEXT,reference.SYSTEM,reference.STAT_OUTPUT)
 phase=en.protocol(before[1]);shape=[(index,offset,len(raw)) for index,offset,raw in row['patches']]
 if phase==en.READY:
  assert row['exported']==reference.REPLAY and row['copy_completion_scripted'] is True
  assert shape==[(1,en.PROTOCOL+en.FIELDS['completed_bytes'],16)]
 else:
  assert phase in ('FRESH',en.DONE) and row['exported']!=reference.REPLAY
  assert row['copy_completion_scripted'] is False
  assert shape==([] if row['exported']==reference.INIT else [(1,0,8),(1,24,24)])
 after=reference.apply_patches(before,row['patches']);assert after==row['input']
 return after
def caller_input(before,row):
 if row.get('regular_case') is True:return regular_model.caller_input(before,row)
 return directory_caller_input(before,row)
def model_summary(row):
 assert row['kind']=='summary'
 out={k:v for k,v in row.items() if k not in ('final_buffers','final_stat_prefix')}
 out['final_buffers']=[dict(bytes=len(raw),sha256=sha(raw)) for raw in row['final_buffers']]
 out['final_stat_prefix_hex']=row['final_stat_prefix'].hex()
 return out
def scenarios(fixtures):
 result=list(cases.scenario_specs(fixtures))
 assert len(result)==11 and len({x['name'] for x in result})==11
 return result
def established_enumeration(payload):
 """Only a model-established isolated precondition; no native init/open credit."""
 image=owner.coordinator.with_payload(payload)
 current=en.with_protocol_zero(owner.context());system=en.system()
 for entry,request,wanted in ((owner.INIT,None,0),(owner.OPEN,(0,2,524288,0),0),
                              (owner.DISPATCH,(32,0,0,0),1)):
  if request is not None:current=owner.request(current,*request)
  result,current,stage=owner.oracle(entry,image,current,system[en.TRANSFER:en.TRANSFER+4096],
   linear_return=len(payload),linear_payload=payload)
  assert result==wanted
  system=system[:en.TRANSFER]+stage+system[en.TRANSFER+4096:]
 return image,current,system,owner.poison(reference.STAT_OUTPUT,211)
def isolated_row(category,name,entry,inputs,payload,*,golden=None,unchanged=False):
 assert category in ('original-enumeration-fixture','original-enumeration-protocol')
 assert entry in (reference.PROBE,reference.REPLAY)
 result,after=reference.expected(entry,*inputs,linear_return=len(payload),linear_payload=payload)
 if golden is not None:assert result==(golden&owner.MASK),(name,result,golden)
 if unchanged:assert after==inputs,name
 assert after[3]==inputs[3]
 return dict(kind='isolated',scenario=category+'/'+name,index=1,name=name,exported=entry,
  category=category,before=inputs,input=inputs,patches=(),expected_return=result,expected_after=after,
  linear_return=len(payload),linear_payload=payload,copy_completion_scripted=False,
  isolated_completion_fields_model_established=(entry==reference.REPLAY),
  golden_return=None if golden is None else str(golden&owner.MASK),all_roots_unchanged=unchanged)
def isolated_fixture_rows():
 specs=list(original_enumeration.fixture_cases())
 assert len(specs)==34 and len({x['name'] for x in specs})==34
 for spec in specs:
  payload=spec['data'];image,raw,system,stat_output=established_enumeration(payload)
  if 'cursor' in spec or 'generation' in spec:
   def alter(state):
    state['ofd'][0][2]=spec.get('cursor',0)
    state['ofd'][0][0]=spec.get('generation',state['ofd'][0][0])
   raw=owner.changed_state(raw,alter)
  raw=owner.request(raw,217,spec.get('descriptor',0),0,spec['count'])
  inputs=(image,raw,system,stat_output)
  row=isolated_row('original-enumeration-fixture',spec['name']+'-probe',reference.PROBE,inputs,payload)
  yield row
  if row['expected_return']==1:
   image,raw,system,stat_output=row['expected_after']
   assert raw[en.AUTHORITY:en.AUTHORITY+en.AUTHORITY_BYTES]==inputs[1][en.AUTHORITY:en.AUTHORITY+en.AUTHORITY_BYTES]
   complete=en.pget(raw,'candidate_result') if spec['completed']=='all' else spec['completed']
   assert complete is not None
   raw=en.copy_result(raw,complete,spec['fault'])
   yield isolated_row('original-enumeration-fixture',spec['name']+'-replay',reference.REPLAY,
    (image,raw,system,stat_output),payload,golden=0)
  else:assert row['expected_return']==0 and en.protocol(row['expected_after'][1])==en.DONE


def isolated_protocol_rows():
 """Exact original 53 refusal inputs and three positive protocol steps."""
 payload=owner.coordinator.tombstone_payload()
 image,fresh,system,stat_output=established_enumeration(payload)
 fresh=owner.request(fresh,217,0,0,4096)
 def row(label,entry,raw,sysraw,golden,unchanged=True):
  return isolated_row('original-enumeration-protocol',label,entry,
   (image,raw,sysraw,stat_output),payload,golden=golden,unchanged=unchanged)
 yield row('replay-before-probe',reference.REPLAY,fresh,system,-22)
 for value in (0,(1<<32)|217,217|(1<<30),owner.MASK):
  yield row('internal-number-'+str(value),reference.PROBE,owner.changed_word(fresh,0,value),system,-22)
 for at in (en.PROTOCOL,en.PROTOCOL+168,en.PROTOCOL+415):
  bad=bytearray(fresh);bad[at]=1
  yield row('fresh-protocol-corruption-'+str(at),reference.PROBE,bytes(bad),system,-22)
 positive=row('positive-probe',reference.PROBE,fresh,system,1,False);yield positive
 _,ready,ready_system,_=positive['expected_after']
 yield row('probe-reentry',reference.PROBE,ready,ready_system,-16)
 for complete,fault in ((1,1),(23,1),(25,1),(55,1),(79,1),(81,1),(0,0),(24,0),(80,1),(80,2),(owner.MASK,1)):
  yield row('copy-prefix-%d-%d'%(complete,fault),reference.REPLAY,en.copy_result(ready,complete,fault),ready_system,-22)
 valid=en.copy_result(ready,80,0)
 for offset in (8,127):
  bad=bytearray(valid);bad[offset]^=1
  yield row('changed-request-'+str(offset),reference.REPLAY,bytes(bad),ready_system,-22)
 for name in ('candidate_result','candidate_cursor','candidate_generation','emitted_record_count',
              'first_live_cursor','image_length','original_generation','expected_cursor',
              'replay_result','replay_cursor','linux_result','fatal_reason'):
  bad=bytearray(valid);en.pput(bad,**{name:en.pget(bad,name)^1})
  yield row('changed-'+name,reference.REPLAY,bytes(bad),ready_system,-22)
 for at in (128,703,704,9695,9696,18687):
  bad=bytearray(valid);bad[at]^=1
  yield row('changed-authority-'+str(at),reference.REPLAY,bytes(bad),ready_system,-5)
 for at in (en.BACKUP,en.BACKUP+en.AUTHORITY_BYTES-1):
  bad=bytearray(ready_system);bad[at]^=1
  yield row('changed-backup-'+str(at),reference.REPLAY,valid,bytes(bad),-5)
 for at in (en.STAGE,en.STAGE+16,en.STAGE+19,en.SLOTS,en.SLOTS+8,en.SLOTS+16,en.SLOTS+32):
  bad=bytearray(valid);bad[at]^=1
  yield row('changed-candidate-bytes-'+str(at),reference.REPLAY,bytes(bad),ready_system,-22)
 for name,at,mask in (('snapshot-nul',en.SLOTS+33,1),('snapshot-dtype-bit4',en.SLOTS+20,16)):
  bad=bytearray(valid);bad[at]^=mask
  yield row(name,reference.REPLAY,bytes(bad),ready_system,-22)
 completed=row('successful-replay-after-controls',reference.REPLAY,valid,ready_system,0,False);yield completed
 _,done,done_system,_=completed['expected_after']
 yield row('replay-after-done',reference.REPLAY,done,done_system,-16)
 bad=bytearray(done);en.pput(bad,sequence=owner.MASK)
 yield row('sequence-exhaustion',reference.PROBE,bytes(bad),done_system,-75)
 next_owner=owner.request(done,217,1,0,0)
 final=row('second-sequence-at-eof',reference.PROBE,next_owner,done_system,0,False)
 assert en.pget(final['expected_after'][1],'sequence')==2
 yield final
def isolated_rows():
 yield from isolated_fixture_rows()
 yield from isolated_protocol_rows()
def directory_wanted_row(row):
 if row['kind']=='call':
  caller_input(row['before'],row);wanted,after=cases.validate_row(row)
 else:
  assert row['kind']=='isolated' and row['before']==row['input'] and row['patches']==()
  assert row['exported'] in (reference.PROBE,reference.REPLAY)
  wanted,after=reference.expected_row(row)
  if row['golden_return'] is not None:assert str(wanted)==row['golden_return']
  if row['all_roots_unchanged']:assert after==row['input']
 assert wanted==row['expected_return'] and after==row['expected_after']
 return wanted,after
def wanted_row(row):
 if row.get('regular_case') is True:return regular_model.validate_row(row)
 return directory_wanted_row(row)
def directory_model_checks(fixtures):
 entries=Counter();phases=Counter();isolated=[];flows=[];flow_calls=0;scripted=0;stats=0
 for row in isolated_rows():
  wanted,after=wanted_row(row)
  assert after[3]==row['input'][3]
  isolated.append(dict(identifier=identifier(row),category=row['category'],exported=row['exported'],
   result=str(wanted),all_roots_unchanged=row['all_roots_unchanged'],
   golden_return=row['golden_return'],input_sha256=[sha(x) for x in row['input']],
   after_sha256=[sha(x) for x in after]))
  entries[row['exported']]+=1;phases[row['category']]+=1
 for spec in scenarios(fixtures):
  current=cases.initial_buffers(spec);n=0;summary=None
  for row in cases.trace(spec):
   if row['kind']=='summary':
    assert summary is None and row['final_buffers']==current and row['model_calls']==n
    assert row['complete_shared_directory_walk'] is True
    summary=model_summary(row);flows.append(summary);continue
   assert summary is None and row['index']==n+1
   inputs=caller_input(current,row);wanted,current=wanted_row(row)
   assert inputs==row['input'];n+=1;flow_calls+=1
   entries[row['exported']]+=1;phases['retained-four-buffer-flow']+=1
   scripted+=int(row['copy_completion_scripted'])
   stats+=int(row['exported']==reference.DISPATCH and owner.get(row['input'][1])==5)
  assert summary is not None
 assert flow_calls==401 and len(flows)==11
 protocol=[x for x in isolated if x['category']=='original-enumeration-protocol']
 assert len(protocol)==56 and sum(x['all_roots_unchanged'] for x in protocol)==53
 return dict(status='MODEL_PASS',total_model_calls=sum(entries.values()),entries=dict(entries),phases=dict(phases),
  isolated_calls=len(isolated),isolated_cases=isolated,original_fixture_specs=34,
  original_protocol_refusals=53,original_protocol_positive_steps=3,
  retained_flow_calls=flow_calls,retained_flows=flows,stat_calls_in_retained_flows=stats,
  scripted_completion_steps=scripted,model_established_isolated_state=True,
  actual_native_calls=0,new_hia_compiles=0,guest_executions=0,actual_usercopy_calls=0)


def prior_matrix_model_checks(fixtures):
 original=directory_model_checks(fixtures)
 assert original['total_model_calls']==509 and original['isolated_calls']==108
 assert original['retained_flow_calls']==401 and len(original['retained_flows'])==11
 entries=Counter(original['entries']);phases=Counter(original['phases'])
 isolated=list(original['isolated_cases']);flows=list(original['retained_flows'])
 isolated_counts=[0,0];flow_counts=[0,0];new_stats=0;versioned_returns=0;dispatch_changes=set()
 for row in regular_model.retained_isolated_rows():
  wanted,after=wanted_row(row);is_seek=row.get('seek_v1_case') is True
  if row.get('read_dispatch_return_versioned') is True:dispatch_changes.add(row['name'])
  isolated.append(dict(identifier=identifier(row),category=row['category'],exported=row['exported'],
   result=str(wanted),all_roots_unchanged=row['all_roots_unchanged'],
   golden_return=row['golden_return'],input_sha256=[sha(x) for x in row['input']],
   after_sha256=[sha(x) for x in after]))
  entries[row['exported']]+=1;phases[row['category']]+=1;isolated_counts[int(is_seek)]+=1
 for spec in regular_model.previous.scenario_specs():
  current=regular_model.initial_buffers(spec);n=0;summary=None
  for row in regular_model.trace(spec):
   if row['kind']=='summary':
    assert summary is None and row['final_buffers']==current and row['model_calls']==n
    assert row['regular_inode_lifecycle'] is True and row['protocol_remains_fresh'] is True
    summary=model_summary(row);flows.append(summary);continue
   assert summary is None and row['index']==n+1
   inputs=caller_input(current,row);wanted,current=wanted_row(row)
   assert inputs==row['input'];n+=1
   is_seek=row.get('seek_v1_case') is True;flow_counts[int(is_seek)]+=1
   entries[row['exported']]+=1;phases[phase_of(row)]+=1
   assert row['copy_completion_scripted'] is False
   new_stats+=int(row['exported']==reference.DISPATCH and owner.get(row['input'][1])==5)
   versioned_returns+=int(row.get('legacy_zero_set_return_versioned') is True)
  assert summary is not None
 assert isolated_counts==[181,152] and flow_counts==[42,48]
 assert (len(flows),len(isolated),versioned_returns)==(15,441,1)
 assert sum(entries.values())==932
 assert dispatch_changes==set(regular_model.dispatch_cases.RETAINED_RETURN_UPDATES)
 result=dict(original)
 result.update(total_model_calls=932,entries=dict(entries),phases=dict(phases),
  isolated_calls=441,isolated_cases=isolated,retained_flow_calls=491,retained_flows=flows,
  stat_calls_in_retained_flows=original['stat_calls_in_retained_flows']+new_stats,
  unchanged_directory_regression_model=original,
  versioned_prior_matrix_returns=2,versioned_prior_matrix_names=sorted(dispatch_changes),
  previous_matrix_calls=932,unchanged_prior_matrix_returns=930,
  regular_golden_calls=181,seek_golden_calls=152,
  regular_retained_flow_calls=42,seek_retained_flow_calls=48,
  regular_retained_flow_count=2,seek_retained_flow_count=2,
  owner_stat_calls_in_retained_flows=new_stats,
  versioned_legacy_seek_returns=versioned_returns,
  excluded_old_unsupported_seek_goldens=8,
  inactive_protocol_preparation='exact frozen inactive model padding initialized before allocation only',
  existing_oracles_or_module_globals_modified=False)
 return result

def routed_matrix_model_checks(fixtures):
 original=prior_matrix_model_checks(fixtures)
 assert original['total_model_calls']==932 and original['isolated_calls']==441
 assert original['retained_flow_calls']==491 and len(original['retained_flows'])==15
 entries=Counter(original['entries']);phases=Counter(original['phases'])
 isolated=list(original['isolated_cases']);flows=list(original['retained_flows'])
 golden_count=0;flow_count=0;read_count=0;setup_count=0;dispatch_changes=set()
 for row in regular_model.read_isolated_rows():
  wanted,after=wanted_row(row)
  assert row['exported']==reference.DISPATCH and row['read_v1_case'] is True
  assert row['read_subject_call'] is False
  if row['read_dispatch_return_versioned']:dispatch_changes.add(row['name'])
  isolated.append(dict(identifier=identifier(row),category=row['category'],exported=row['exported'],
   result=str(wanted),all_roots_unchanged=row['all_roots_unchanged'],
   golden_return=row['golden_return'],input_sha256=[sha(x) for x in row['input']],
   after_sha256=[sha(x) for x in after]))
  entries[row['exported']]+=1;phases[row['category']]+=1;golden_count+=1
 for spec in regular_model.read_scenario_specs():
  current=regular_model.initial_buffers(spec);n=0;summary=None
  for row in regular_model.trace(spec):
   if row['kind']=='summary':
    assert summary is None and row['final_buffers']==current and row['model_calls']==n
    assert row['read_v1_lifecycle'] is True and row['protocol_remains_fresh'] is True
    summary=model_summary(row);flows.append(summary);continue
   assert summary is None and row['index']==n+1 and row['read_v1_case'] is True
   inputs=caller_input(current,row);wanted,current=wanted_row(row)
   assert inputs==row['input'];n+=1;flow_count+=1
   is_read=row['original_read_step']
   read_count+=int(is_read);setup_count+=int(not is_read)
   assert row['read_subject_call'] is False and row['copy_completion_scripted'] is False
   assert row['original_export']==(regular_model.READ_PROVIDER if is_read else row['exported'])
   if is_read:assert row['exported']==reference.DISPATCH
   assert current[0]==inputs[0] and current[2]==inputs[2]
   entries[row['exported']]+=1;phases[phase_of(row)]+=1
  assert summary is not None
 assert (golden_count,flow_count,read_count,setup_count)==(689,48,23,25)
 assert (len(flows),len(isolated))==(17,1130) and sum(entries.values())==1669
 assert dispatch_changes==set(regular_model.dispatch_cases.PROVIDER_NONREAD_UPDATES)
 assert entries==Counter({reference.DISPATCH:1333,reference.INIT:18,reference.OPEN:37,
  regular_model.REGULAR_OPEN:92,reference.PROBE:98,reference.REPLAY:91})
 result=dict(original)
 result.update(total_model_calls=1669,entries=dict(entries),phases=dict(phases),
  isolated_calls=1130,isolated_cases=isolated,retained_flow_calls=539,retained_flows=flows,
  versioned_prior_matrix_model=original,read_golden_calls=689,
  versioned_lifted_nonread_returns=3,versioned_lifted_nonread_names=sorted(dispatch_changes),
  replacement_manifest=regular_model.dispatch_cases.replacement_manifest(),
  supplemental_215_cases_executed_here=0,
  read_retained_flow_calls=48,read_retained_flow_count=2,
  original_read_steps_through_dispatch=23,old_owner_setup_entries_in_read_flows=25,
  total_standalone_read_entry_calls=0,total_dispatch_entry_calls=1333,
  read_dispatch_views=[0,1,3],system_unchanged_for_owner_operations=True,
  existing_oracles_or_module_globals_modified=False)
 return result

def model_checks(fixtures):
 original=routed_matrix_model_checks(fixtures)
 assert original['total_model_calls']==1669 and original['isolated_calls']==1130
 assert original['retained_flow_calls']==539 and len(original['retained_flows'])==17
 entries=Counter(original['entries']);phases=Counter(original['phases'])
 isolated=list(original['isolated_cases']);seen=set()
 for row in regular_model.compact_isolated_rows():
  wanted,after=wanted_row(row)
  assert row['kind']=='isolated' and row['compact_error_case'] is True
  assert row['exported']==reference.DISPATCH and row['all_roots_unchanged'] is True
  assert after==row['input'] and wanted==(-row['independent_errno']&owner.MASK)
  assert row['read_import_expected'] is False and row['read_subject_call'] is False
  assert row['actual_native_setup_credit'] is False and row['copy_completion_scripted'] is False
  key=(row['compact_kind'],row['compact_descriptor'],row['compact_high'],row['compact_number'])
  assert key not in seen;seen.add(key)
  assert owner.get(row['input'][1])==row['compact_high']|row['compact_number']
  assert regular_model.dispatch_reference.route(owner.get(row['input'][1]))==(0 if row['compact_high'] else 2)
  isolated.append(dict(identifier=identifier(row),category=row['category'],exported=row['exported'],
   result=str(wanted),all_roots_unchanged=True,golden_return=row['golden_return'],
   input_sha256=[sha(x) for x in row['input']],after_sha256=[sha(x) for x in after]))
  entries[row['exported']]+=1;phases[row['category']]+=1
 assert seen=={(kind,fd,high,nr) for kind in (1,2,3) for fd in (0,7,owner.MASK)
  for high in (0,1<<32,1<<63) for nr in (1,18,19,20,77)}
 assert len(seen)==135 and len(isolated)==1265 and sum(entries.values())==1804
 assert entries==Counter({reference.DISPATCH:1468,reference.INIT:18,reference.OPEN:37,
  regular_model.REGULAR_OPEN:92,reference.PROBE:98,reference.REPLAY:91})
 result=dict(original)
 result.update(total_model_calls=1804,isolated_calls=1265,isolated_cases=isolated,
  entries=dict(entries),phases=dict(phases),total_dispatch_entry_calls=1468,
  unchanged_routed_matrix_calls=1669,unchanged_routed_model_sha256=sha(
   json.dumps(original,sort_keys=True,separators=(',',':')).encode()),
  compact_directory_error_isolated_calls=135,compact_directory_error_retained_flow_calls=0,
  compact_directory_error_read_provider_calls=0,compact_directory_error_actual_native_setup=0,
  compact_directory_errno_table={str(k):v for k,v in regular_model.dispatch_cases.COMPACT_DIRECTORY_ERRNOS.items()},
  compact_directory_error_fixture_source=regular_model.dispatch_cases.COMPACT_SOURCE_TEST,
  compact_directory_error_fixture_source_sha256=regular_model.dispatch_cases.COMPACT_SOURCE_TEST_SHA256)
 return result

def directory_verify_observation(row,result,after,guards_before,guards_after):
 wanted,expected=wanted_row(row)
 assert type(result) is int and 0<=result<=owner.MASK and result==wanted
 assert len(after)==len(guards_before)==len(guards_after)==4
 assert guards_before==guards_after and all(len(bytes.fromhex(x))==64 for x in guards_before)
 assert tuple(after)==expected and after[0]==row['input'][0]
 if row['exported'] in (reference.PROBE,reference.REPLAY):assert after[3]==row['input'][3]
 elif row['exported']==reference.DISPATCH and owner.get(row['input'][1])==5:
  assert after[1]==row['input'][1] and after[2]==row['input'][2]
  if result==0:assert after[3][144:]==row['input'][3][144:]
  else:assert after[3]==row['input'][3]
 return wanted,expected
def verify_observation(row,result,after,guards_before,guards_after):
 if row.get('regular_case') is not True:
  return directory_verify_observation(row,result,after,guards_before,guards_after)
 wanted,expected=wanted_row(row)
 assert type(result) is int and 0<=result<=owner.MASK and result==wanted
 assert len(after)==len(guards_before)==len(guards_after)==4
 assert guards_before==guards_after and all(len(bytes.fromhex(x))==64 for x in guards_before)
 assert tuple(after)==expected and after[0]==row['input'][0] and after[2]==row['input'][2]
 if row['exported']==reference.DISPATCH and len(row['input'][1])>=8 and owner.get(row['input'][1])==5:
  assert after[1]==row['input'][1]
  if result==0:assert after[3][144:]==row['input'][3][144:]
  else:assert after[3]==row['input'][3]
 if row['exported']==regular_model.REGULAR_OPEN:assert after[3]==row['input'][3]
 return wanted,expected
def directory_observation_controls():
 """Synthetic observer/caller corruption only, never an HIA mutant or native call."""
 chosen={}
 spec=next(cases.scenario_specs())
 for row in cases.trace(spec):
  if row['kind']!='call':continue
  if row['exported']==reference.DISPATCH and owner.get(row['input'][1])==5 and row['expected_return']==0:
   chosen.setdefault('stat',row)
  if row['exported']==reference.PROBE:chosen.setdefault('probe',row)
  if row['exported']==reference.REPLAY:chosen.setdefault('replay',row)
  if len(chosen)==3:break
 assert set(chosen)=={'stat','probe','replay'}
 records=[]
 def guards(row):
  return [hashlib.shake_256(('guard/'+name).encode()).digest(64).hex() for name in allocation_names(row['scenario'])]
 def rejected(name,action):
  caught=None
  try:action()
  except (AssertionError,reference.ProtocolPrecondition) as error:caught=type(error).__name__
  assert caught is not None,name
  records.append(dict(name=name,rejected=True,exception=caught,synthetic=True,new_native_calls=0))
 def damage(row,part,at):
  after=list(row['expected_after']);raw=bytearray(after[part]);raw[at]^=1;after[part]=bytes(raw)
  return tuple(after)
 for row in chosen.values():
  g=guards(row);verify_observation(row,row['expected_return'],row['expected_after'],g,g)
 st,pr,re=(chosen[name] for name in ('stat','probe','replay'))
 rejected('wrong-return',lambda:verify_observation(st,owner.MASK,st['expected_after'],guards(st),guards(st)))
 for name,row,part,at in (
  ('stat-owner-byte',st,1,owner.ROWS),('stat-unused-system',st,2,en.BACKUP),
  ('stat-mode-field',st,3,24),('stat-output-suffix',st,3,144),
  ('enum-unused-stat-output',pr,3,0),('readonly-image-byte',pr,0,1024)):
  rejected(name,lambda row=row,part=part,at=at:verify_observation(
   row,row['expected_return'],damage(row,part,at),guards(row),guards(row)))
 badguards=guards(st);badguards[3]='00'+badguards[3][2:]
 if badguards==guards(st):badguards[3]='01'+badguards[3][2:]
 rejected('canary-byte',lambda:verify_observation(st,st['expected_return'],st['expected_after'],guards(st),badguards))
 bad=dict(st,patches=(*st['patches'],(1,owner.ROWS,b'\0')))
 rejected('undeclared-owner-patch',lambda:caller_input(st['before'],bad))
 bad=dict(re,exported=reference.DISPATCH)
 rejected('owner-call-during-ready',lambda:caller_input(re['before'],bad))
 bad=dict(re,patches=((1,0,b'\0'*8),(1,24,b'\0'*24)))
 rejected('request-write-during-ready',lambda:caller_input(re['before'],bad))
 wrong=list(st['before']);raw=bytearray(wrong[3]);raw[-1]^=1;wrong[3]=bytes(raw)
 rejected('continuation-byte-mismatch',lambda:caller_input(tuple(wrong),st))
 assert len(records)==12
 return dict(status='OBSERVER_CONTROLS_PASS',positive_comparisons=3,controls=records,
  synthetic_controls=12,new_native_calls=0,new_library_loads=0,guest_executions=0)


def regular_stat_observation_controls():
 result=directory_observation_controls();records=list(result['controls']);chosen={}
 for row in regular_model.trace(regular_model.scenario_specs()[0]):
  if row['kind']!='call':continue
  if row['exported']==regular_model.REGULAR_OPEN and row['expected_return']<8:chosen.setdefault('open',row)
  if row['exported']==reference.DISPATCH and owner.get(row['input'][1])==5 and row['expected_return']==0:chosen.setdefault('stat',row)
  if row['exported']==reference.DISPATCH and owner.get(row['input'][1])==3 and row['expected_return']==0:chosen.setdefault('close',row)
  if len(chosen)==3:break
 assert set(chosen)=={'open','stat','close'}
 def guards(row):
  return [hashlib.shake_256(('guard/'+name).encode()).digest(64).hex() for name in allocation_names(row['scenario'])]
 def rejected(name,action):
  caught=None
  try:action()
  except (AssertionError,reference.ProtocolPrecondition) as error:caught=type(error).__name__
  assert caught is not None,name
  records.append(dict(name=name,rejected=True,exception=caught,synthetic=True,new_native_calls=0))
 def damage(row,part,at):
  after=list(row['expected_after']);raw=bytearray(after[part]);raw[at]^=1;after[part]=bytes(raw)
  return tuple(after)
 for row in chosen.values():
  g=guards(row);verify_observation(row,row['expected_return'],row['expected_after'],g,g)
 op,st=chosen['open'],chosen['stat']
 rejected('regular-open-wrong-return',lambda:verify_observation(op,owner.MASK,op['expected_after'],guards(op),guards(op)))
 for name,row,part,at in (
  ('regular-stat-size-byte',st,3,48),('regular-open-sidecar-inode-byte',op,1,owner.ROWS+24),
  ('regular-unused-system-byte',st,2,en.BACKUP)):
  rejected(name,lambda row=row,part=part,at=at:verify_observation(row,row['expected_return'],damage(row,part,at),guards(row),guards(row)))
 bad=dict(st,patches=(*st['patches'],(1,owner.ROWS,b'\0')))
 rejected('regular-binding-patch-not-request',lambda:caller_input(st['before'],bad))
 for phase in (en.READY,en.DONE,en.FATAL):
  raw=bytearray(st['before'][1]);en.pput(raw,magic=en.MAGIC,version=1,phase=phase,sequence=1)
  assert en.protocol(raw)==phase
  rejected('fixture-initializer-refuses-active-phase-'+str(phase),lambda raw=bytes(raw):regular_model.fresh(raw))
 raw=bytearray(regular_model.fd.context());raw[en.PROTOCOL]^=1
 rejected('fixture-initializer-refuses-unrecognized-inactive-bytes',lambda:regular_model.fresh(bytes(raw)))
 assert len(records)==21
 result.update(positive_comparisons=6,controls=records,synthetic_controls=21,
  regular_controls=9,active_protocol_initializer_refusals=3,existing_directory_controls=12)
 return result


def seek_observation_controls():
 result=regular_stat_observation_controls();records=list(result['controls'])
 selected=None
 for row in regular_model.isolated_rows():
  if row.get('seek_v1_case') is True and row['name']=='1024-set-zero':
   selected=row;break
 assert selected is not None
 row=selected;state=owner.decode(row['input'][1][owner.STATE:owner.STATE+owner.STATE_BYTES])
 index=state['fd'][owner.get(row['input'][1],24)&0xffffffff][1]-1
 assert 0<=index<8 and row['expected_return']==0
 guards=[hashlib.shake_256(('guard/'+name).encode()).digest(64).hex() for name in allocation_names(row['scenario'])]
 verify_observation(row,row['expected_return'],row['expected_after'],guards,guards)
 def rejected(name,action):
  caught=None
  try:action()
  except (AssertionError,reference.ProtocolPrecondition) as error:caught=type(error).__name__
  assert caught is not None,name
  records.append(dict(name=name,rejected=True,exception=caught,synthetic=True,new_native_calls=0))
 def restore_word(at):
  after=list(row['expected_after']);context=bytearray(after[1])
  assert context[at:at+8]!=row['input'][1][at:at+8]
  context[at:at+8]=row['input'][1][at:at+8];after[1]=bytes(context)
  return tuple(after)
 rejected('seek-prior-unsupported-return',lambda:verify_observation(
  row,(-95)&owner.MASK,row['expected_after'],guards,guards))
 for name,at in (
  ('seek-cursor-not-published',owner.STATE+400+48*index),
  ('seek-generation-not-published',owner.STATE+384+48*index),
  ('seek-mirror-cursor-not-published',owner.MIRROR+400+48*index),
  ('seek-typed-generation-not-published',owner.ROWS+8+64*index)):
  rejected(name,lambda at=at:verify_observation(row,row['expected_return'],restore_word(at),guards,guards))
 after=list(row['expected_after']);output=bytearray(after[3]);output[0]^=1;after[3]=bytes(output)
 rejected('seek-output-byte',lambda:verify_observation(row,row['expected_return'],tuple(after),guards,guards))
 assert len(records)==27
 result.update(positive_comparisons=7,controls=records,synthetic_controls=27,
  existing_regular_and_directory_controls=21,new_seek_controls=6)
 return result

def phase_of(row):
 if row['kind']=='isolated':return row['category']
 if row.get('read_v1_case') is True:return 'retained-read-four-buffer-flow'
 if row.get('seek_v1_case') is True:return 'retained-seek-four-buffer-flow'
 return 'retained-regular-four-buffer-flow' if row.get('regular_case') is True else 'retained-four-buffer-flow'
def state_origin(row):
 if row['kind']=='isolated':return 'independent model-established precondition; no native setup credit'
 if row['exported']==reference.INIT:return 'model-established empty canonical input before actual native init'
 return 'actual retained native continuation'
def encoded_patches(row):
 return [dict(buffer=index,offset=offset,hex=raw.hex()) for index,offset,raw in row['patches']]
def read_observation_controls():
 result=seek_observation_controls();records=list(result['controls']);chosen={}
 assert result['synthetic_controls']==27
 wanted={'1024-read-block-0':'read','1024-pread-block-0':'pread','1024-second-bad-1':'failure'}
 for row in regular_model.read_isolated_rows():
  if row['name'] in wanted:chosen[wanted[row['name']]]=row
  if len(chosen)==3:break
 assert set(chosen)=={'read','pread','failure'}
 def guards(row):
  return [hashlib.shake_256(('guard/'+name).encode()).digest(64).hex() for name in allocation_names(row['scenario'])]
 def rejected(name,action):
  caught=None
  try:action()
  except (AssertionError,reference.ProtocolPrecondition) as error:caught=type(error).__name__
  assert caught is not None,name
  records.append(dict(name=name,rejected=True,exception=caught,synthetic=True,new_native_calls=0))
 def changed(row,part,offset):
  after=list(row['expected_after']);raw=bytearray(after[part]);raw[offset]^=1;after[part]=bytes(raw)
  return tuple(after)
 for row in chosen.values():
  verify_observation(row,row['expected_return'],row['expected_after'],guards(row),guards(row))
 read,pread,failure=chosen['read'],chosen['pread'],chosen['failure']
 assert 0<read['expected_return']<4096 and pread['expected_after'][1]==pread['input'][1]
 assert failure['expected_return']==((-5)&owner.MASK) and failure['expected_after']==failure['input']
 no_copy=list(read['expected_after']);no_copy[3]=read['input'][3]
 assert tuple(no_copy)!=read['expected_after']
 rejected('read-success-without-copy',lambda:verify_observation(read,read['expected_return'],tuple(no_copy),guards(read),guards(read)))
 state=owner.decode(read['input'][1][owner.STATE:owner.STATE+owner.STATE_BYTES])
 fd=owner.get(read['input'][1],24)&0xffffffff;index=state['fd'][fd][1]-1
 at=owner.ROWS+64*index+8
 raw=bytearray(read['expected_after'][1]);assert raw[at:at+8]!=read['input'][1][at:at+8]
 raw[at:at+8]=read['input'][1][at:at+8]
 no_generation=list(read['expected_after']);no_generation[1]=bytes(raw)
 rejected('read-typed-generation-not-published',lambda:verify_observation(read,read['expected_return'],tuple(no_generation),guards(read),guards(read)))
 for name,row,part,offset in (
  ('pread-cursor-mutation',pread,1,owner.STATE+400),
  ('failed-read-output-prefix-leak',failure,3,0),
  ('read-output-suffix-mutation',read,3,read['expected_return']),
  ('read-unused-system-mutation',read,2,en.BACKUP),
  ('read-immutable-image-mutation',read,0,0)):
  rejected(name,lambda row=row,part=part,offset=offset:verify_observation(row,row['expected_return'],changed(row,part,offset),guards(row),guards(row)))
 pread_flow=None
 for row in regular_model.trace(regular_model.read_scenario_specs()[0]):
  if row['kind']=='call' and row['exported']==regular_model.READ and owner.get(row['input'][1])==17:
   pread_flow=row;break
 assert pread_flow is not None
 assert caller_input(pread_flow['before'],pread_flow)==pread_flow['input']
 bad=dict(pread_flow,patches=(*pread_flow['patches'],(1,owner.ROWS,b'\0')))
 rejected('read-caller-binding-write-outside-request',lambda:caller_input(bad['before'],bad))
 at_root,at_offset,data=pread_flow['patches'][1];assert len(data)==32
 omitted=dict(pread_flow,patches=(pread_flow['patches'][0],(at_root,at_offset,data[:-8])))
 rejected('pread-caller-omits-offset-word',lambda:caller_input(omitted['before'],omitted))
 assert len(records)==36
 result.update(positive_comparisons=10,controls=records,synthetic_controls=36,
  unchanged_seek_and_directory_controls=27,new_read_controls=9)
 return result

def routed_observation_controls():
 result=read_observation_controls();records=list(result['controls'])
 assert result['synthetic_controls']==36
 def guards(row):
  return [hashlib.shake_256(('guard/'+name).encode()).digest(64).hex() for name in allocation_names(row['scenario'])]
 def rejected(name,action):
  caught=None
  try:action()
  except (AssertionError,reference.ProtocolPrecondition) as error:caught=type(error).__name__
  assert caught is not None,name
  records.append(dict(name=name,rejected=True,exception=caught,synthetic=True,new_native_calls=0))
 changed={}
 for row in regular_model.isolated_rows():
  if row.get('read_dispatch_return_versioned') is True:changed[row['name']]=row
 updates=dict(regular_model.dispatch_cases.RETAINED_RETURN_UPDATES)
 updates.update(regular_model.dispatch_cases.PROVIDER_NONREAD_UPDATES)
 assert set(changed)==set(updates) and len(changed)==5
 for name,row in sorted(changed.items()):
  old,new,reason=updates[name]
  assert row['expected_return']==new&owner.MASK and row['expected_after']==row['input']
  g=guards(row);verify_observation(row,row['expected_return'],row['expected_after'],g,g)
  rejected('dispatch-rejects-old-return-'+name,lambda row=row,old=old,g=g:
   verify_observation(row,old&owner.MASK,row['expected_after'],g,g))
 chosen={}
 for row in regular_model.trace(regular_model.read_scenario_specs()[0]):
  if row['kind']!='call':continue
  if row['exported']==reference.INIT:chosen.setdefault('init',row)
  elif row['original_export']!=regular_model.READ_PROVIDER:chosen.setdefault('setup',row)
  elif owner.get(row['input'][1])==17:chosen.setdefault('pread',row)
  if len(chosen)==3:break
 assert set(chosen)=={'init','setup','pread'}
 for row in chosen.values():assert caller_input(row['before'],row)==row['input']
 row=chosen['init']
 bad=dict(row,patches=((1,0,row['input'][1][:8]),))
 rejected('dispatch-init-rejects-even-same-byte-request-write',lambda:caller_input(bad['before'],bad))
 row=chosen['setup']
 assert [(i,at,len(raw)) for i,at,raw in row['patches']]==[(1,0,8),(1,24,24)]
 assert row['before'][1][48:56]==row['input'][1][48:56]
 bad=dict(row,patches=(row['patches'][0],(1,24,row['input'][1][24:56])))
 rejected('dispatch-old-setup-rejects-offset-word-write',lambda:caller_input(bad['before'],bad))
 row=chosen['pread'];assert len(row['patches'][1][2])==32
 bad=dict(row,patches=tuple(reversed(row['patches'])))
 rejected('dispatch-pread-rejects-reordered-request-writes',lambda:caller_input(bad['before'],bad))
 assert len(records)==44
 result.update(positive_comparisons=15,positive_request_comparisons=3,
  controls=records,synthetic_controls=44,retained_read_and_seek_controls=36,
  new_versioned_return_controls=5,new_exact_request_controls=3,
  supplemental_215_controls_executed_here=0)
 return result

def observation_controls():
 result=routed_observation_controls();records=list(result['controls']);chosen={}
 assert result['synthetic_controls']==44
 for row in regular_model.compact_isolated_rows():
  if (row['compact_kind'],row['compact_descriptor'],row['compact_high'])==(2,0,0):
   if row['compact_number'] in (19,77,1):chosen[row['compact_number']]=row
  if len(chosen)==3:break
 assert set(chosen)=={19,77,1}
 for number,wrong,name in (
  (19,9,'compact-directory-readv-wrong-badfd'),
  (77,9,'compact-directory-truncate-wrong-badfd'),
  (1,95,'compact-directory-write-wrong-unsupported')):
  row=chosen[number]
  guards=[hashlib.shake_256(('guard/'+n).encode()).digest(64).hex() for n in allocation_names(row['scenario'])]
  assert row['expected_after']==row['input']
  verify_observation(row,row['expected_return'],row['expected_after'],guards,guards)
  caught=None
  try:verify_observation(row,(-wrong)&owner.MASK,row['expected_after'],guards,guards)
  except (AssertionError,reference.ProtocolPrecondition) as error:caught=type(error).__name__
  assert caught is not None,name
  records.append(dict(name=name,rejected=True,exception=caught,synthetic=True,new_native_calls=0))
 assert len(records)==47
 result.update(positive_comparisons=18,controls=records,synthetic_controls=47,
  retained_routed_controls=44,new_compact_directory_error_controls=3)
 return result

def regular_flow_record(spec,steps,allocation,final):
 assert final['regular_inode_lifecycle'] is True and final['protocol_remains_fresh'] is True
 assert len(steps)==final['model_calls'] and len(allocation)==4
 return dict(name=spec['name'],image_origin='synthetic ext2 metadata fixture; model established before allocation',
  image_sha256=final['immutable_image_sha256'],actual_native_calls=len(steps),
  retained_allocations=allocation,steps=steps,final_model=final,
  initial_canonical_bytes_model_established=True,init_and_opens_actually_called=True,
  only_declared_caller_patches=True,scripted_completion_is_not_usercopy=True,
  physical_grant_qualified=False,complete_shared_directory_walk=False,
  regular_inode_lifecycle=True,inactive_protocol_initialized_before_allocation=True)

class Campaign:
 def __init__(self,output,functions,counts,text_check):
  self.output=output;self.functions=functions;self.counts=counts;self.text_check=text_check
  self.store=Store(output);self.journal=(output/'calls.jsonl').open('w')
  self.stream=lzma.open(output/'observations.jsonl.xz','wt',encoding='utf-8',preset=1);self.flows=[]
 def close(self):self.stream.close();self.journal.close()
 def call(self,row,buffers):
  actual_before=tuple(b.body() for b in buffers)
  assert actual_before==row['before']
  assert [b.name for b in buffers]==allocation_names(row['scenario'])
  if row['kind']=='call':
   caller_input(actual_before,row)
   for index,offset,raw in row['patches']:buffers[index].patch(offset,raw)
  else:assert row['kind']=='isolated' and not row['patches'] and row['before']==row['input']
  before=tuple(b.body() for b in buffers);assert before==row['input']
  spans=[(b.address-32,b.address+b.n+32) for b in buffers]
  assert all(b<=c or d<=a for i,(a,b) in enumerate(spans) for c,d in spans[i+1:])
  gb=[b.guards().hex() for b in buffers];assert gb==[b.guard.hex() for b in buffers]
  wanted,_=wanted_row(row);entry=row['exported'];phase=phase_of(row);ident=identifier(row)
  indices=OPS[entry][1];views=[buffers[index] for index in indices]
  observed=dict(identifier=ident,name=row['name'],kind=row['kind'],phase=phase,scenario=row['scenario'],
   index=row['index'],exported=entry,state_origin=state_origin(row),copy_completion_scripted=row['copy_completion_scripted'],
   caller_before=[self.store.put(x) for x in actual_before],before=[self.store.put(x) for x in before],
   expected_result=str(wanted),linear_return=str(row['linear_return']),linear_payload=self.store.put(row['linear_payload']),
   caller_patches=encoded_patches(row),allocation_ids=[b.name for b in buffers],
   allocations=[dict(address=hex(b.address),bytes=b.n,guard_bytes=32) for b in buffers],
   actual_view_indices=list(indices),actual_view_addresses=[hex(b.address) for b in views],guards_before=gb,
   isolated_completion_fields_model_established=row.get('isolated_completion_fields_model_established',False))
  self.text_check()
  self.counts['attempted']+=1
  for key,value in (('attempted_entries',entry),('attempted_phases',phase)):
   self.counts[key][value]=self.counts[key].get(value,0)+1
  self.journal.write(json.dumps(dict(event='begin',identifier=ident,exported=entry,attempt=self.counts['attempted']))+'\n');self.journal.flush()
  progress(self.output/'call-progress.json',dict(status='AT_CALL_BOUNDARY',calls=self.counts))
  argv=[value for view in views for value in (view.ptr(),view.n)]
  result=int(self.functions[entry](*argv))
  self.counts['returned']+=1
  for key,value in (('entries',entry),('phases',phase)):
   self.counts[key][value]=self.counts[key].get(value,0)+1
  self.journal.write(json.dumps(dict(event='return',identifier=ident,exported=entry,result=str(result),
   return_index=self.counts['returned']))+'\n');self.journal.flush()
  after=tuple(b.body() for b in buffers);ga=[b.guards().hex() for b in buffers]
  observed.update(actual_result=str(result),after=[self.store.put(x) for x in after],guards_after=ga,
   complete_loaded_text_checked_before_after=False)
  try:
   self.text_check();observed['complete_loaded_text_checked_before_after']=True
  except BaseException as error:
   observed['loaded_text_error']=repr(error);raise
  finally:
   self.stream.write(json.dumps(observed,sort_keys=True)+'\n');self.stream.flush()
   progress(self.output/'call-progress.json',dict(status='RETURNED',calls=self.counts))
  verify_observation(row,result,after,gb,ga)
  return result,after
 def execute(self,fixtures):
  for row in isolated_rows():
   buffers=[Buffer(name,raw) for name,raw in zip(allocation_names(row['scenario']),row['input'],strict=True)]
   self.call(row,buffers)
  for spec in scenarios(fixtures):
   buffers=[Buffer(name,raw) for name,raw in zip(allocation_names(spec['name']),cases.initial_buffers(spec),strict=True)]
   allocation=[dict(address=hex(b.address),bytes=b.n) for b in buffers];steps=[];final=None
   for row in cases.trace(spec):
    if row['kind']=='summary':
     assert final is None and tuple(b.body() for b in buffers)==row['final_buffers']
     final=model_summary(row);continue
    assert final is None
    result,after=self.call(row,buffers)
    assert [dict(address=hex(b.address),bytes=b.n) for b in buffers]==allocation
    steps.append(dict(identifier=identifier(row),result=str(result),after_sha256=[sha(x) for x in after]))
   assert final is not None and len(steps)==final['model_calls']
   self.flows.append(dict(name=spec['name'],image_origin=spec['fixture']['origin'],
    image_sha256=sha(spec['fixture']['image']),actual_native_calls=len(steps),
    retained_allocations=allocation,steps=steps,final_model=final,
    initial_canonical_bytes_model_established=True,init_and_opens_actually_called=True,
    only_declared_caller_patches=True,scripted_completion_is_not_usercopy=True,
    physical_grant_qualified=False,complete_shared_directory_walk=True))
  self.execute_regular()
 def execute_regular(self):
  for row in regular_model.isolated_rows():
   buffers=[Buffer(name,raw) for name,raw in zip(allocation_names(row['scenario']),row['input'],strict=True)]
   self.call(row,buffers)
  for spec in regular_model.scenario_specs():
   buffers=[Buffer(name,raw) for name,raw in zip(allocation_names(spec['name']),regular_model.initial_buffers(spec),strict=True)]
   allocation=[dict(address=hex(b.address),bytes=b.n) for b in buffers];steps=[];final=None
   for row in regular_model.trace(spec):
    if row['kind']=='summary':
     assert final is None and tuple(b.body() for b in buffers)==row['final_buffers']
     final=model_summary(row);continue
    assert final is None
    result,after=self.call(row,buffers)
    assert [dict(address=hex(b.address),bytes=b.n) for b in buffers]==allocation
    steps.append(dict(identifier=identifier(row),result=str(result),after_sha256=[sha(x) for x in after]))
   assert final is not None
   self.flows.append(regular_flow_record(spec,steps,allocation,final))


def replay(original,fixtures):
 output=Path(original['output']).resolve();store_=Store(output,create=False)
 entries=Counter();phases=Counter();allocations={};count=0;expected_flows=[]
 with lzma.open(output/'observations.jsonl.xz','rt',encoding='utf-8') as stream,(output/'calls.jsonl').open() as journal:
  def read_one(case,previous=None):
   nonlocal count
   line=stream.readline();assert line and len(line)<=96000
   row=json.loads(line);entry=case['exported'];phase=phase_of(case);ident=identifier(case)
   for key,value in dict(identifier=ident,name=case['name'],kind=case['kind'],phase=phase,
    scenario=case['scenario'],index=case['index'],exported=entry,state_origin=state_origin(case),
    copy_completion_scripted=case['copy_completion_scripted'],caller_patches=encoded_patches(case),
    allocation_ids=allocation_names(case['scenario']),actual_view_indices=list(OPS[entry][1]),
    isolated_completion_fields_model_established=case.get('isolated_completion_fields_model_established',False)).items():
    assert row[key]==value,key
   assert row['linear_return']==str(case['linear_return'])
   assert store_.get(row['linear_payload'])==case['linear_payload']
   assert len(row['allocations'])==len(row['before'])==len(row['after'])==len(row['caller_before'])==4
   assert len(row['actual_view_addresses'])==3
   guards=[hashlib.shake_256(('guard/'+name).encode()).digest(64).hex() for name in row['allocation_ids']]
   assert row['guards_before']==row['guards_after']==guards
   spans=[]
   for name,allocation,ref in zip(row['allocation_ids'],row['allocations'],row['before'],strict=True):
    if name in allocations:assert allocations[name]==allocation
    else:allocations[name]=allocation
    at=int(allocation['address'],16);size=allocation['bytes']
    assert allocation['guard_bytes']==32 and size==ref['bytes'] and 0<=size<=MAX_BUFFER
    assert at>=32 and at+size+32<1<<64
    span=(at-32,at+size+32);assert all(span[1]<=lo or hi<=span[0] for lo,hi in spans);spans.append(span)
   assert row['actual_view_addresses']==[row['allocations'][i]['address'] for i in OPS[entry][1]]
   caller_before=tuple(store_.get(ref) for ref in row['caller_before'])
   before=tuple(store_.get(ref) for ref in row['before'])
   after=tuple(store_.get(ref) for ref in row['after'])
   assert caller_before==case['before'] and before==case['input']
   if previous is not None:assert caller_before==previous,'Actual four-buffer continuation differs'
   if case['kind']=='call':assert caller_input(caller_before,case)==before
   else:assert caller_before==before
   result=int(row['actual_result']);wanted,_=verify_observation(case,result,after,row['guards_before'],row['guards_after'])
   assert row['expected_result']==str(wanted)
   assert row['complete_loaded_text_checked_before_after'] is True
   count+=1
   first=journal.readline();second=journal.readline();assert first and second
   assert json.loads(first)==dict(event='begin',identifier=ident,exported=entry,attempt=count)
   assert json.loads(second)==dict(event='return',identifier=ident,exported=entry,result=row['actual_result'],return_index=count)
   entries[entry]+=1;phases[phase]+=1
   return row,after
  for case in isolated_rows():read_one(case)
  for spec in scenarios(fixtures):
   previous=cases.initial_buffers(spec);steps=[];final=None;allocation=None
   for case in cases.trace(spec):
    if case['kind']=='summary':
     assert final is None and previous==case['final_buffers']
     final=model_summary(case);continue
    assert final is None
    row,after=read_one(case,previous);previous=after
    actual=[dict(address=x['address'],bytes=x['bytes']) for x in row['allocations']]
    if allocation is None:allocation=actual
    else:assert allocation==actual
    steps.append(dict(identifier=identifier(case),result=row['actual_result'],after_sha256=[sha(x) for x in after]))
   assert final is not None and allocation is not None and len(steps)==final['model_calls']
   expected_flows.append(dict(name=spec['name'],image_origin=spec['fixture']['origin'],
    image_sha256=sha(spec['fixture']['image']),actual_native_calls=len(steps),
    retained_allocations=allocation,steps=steps,final_model=final,
    initial_canonical_bytes_model_established=True,init_and_opens_actually_called=True,
    only_declared_caller_patches=True,scripted_completion_is_not_usercopy=True,
    physical_grant_qualified=False,complete_shared_directory_walk=True))
  for case in regular_model.isolated_rows():read_one(case)
  for spec in regular_model.scenario_specs():
   previous=regular_model.initial_buffers(spec);steps=[];final=None;allocation=None
   for case in regular_model.trace(spec):
    if case['kind']=='summary':
     assert final is None and previous==case['final_buffers']
     final=model_summary(case);continue
    assert final is None
    row,after=read_one(case,previous);previous=after
    actual=[dict(address=x['address'],bytes=x['bytes']) for x in row['allocations']]
    if allocation is None:allocation=actual
    else:assert allocation==actual
    steps.append(dict(identifier=identifier(case),result=row['actual_result'],after_sha256=[sha(x) for x in after]))
   assert final is not None and allocation is not None
   expected_flows.append(regular_flow_record(spec,steps,allocation,final))
  assert stream.readline()=='' and journal.readline()==''
 assert count==original['model']['total_model_calls']
 counts=dict(attempted=count,returned=count,entries=dict(entries),attempted_entries=dict(entries),
  phases=dict(phases),attempted_phases=dict(phases))
 assert original['calls']==counts
 assert original['model']['entries']==dict(entries) and original['model']['phases']==dict(phases)
 assert json.loads((output/'call-progress.json').read_bytes())==dict(status='RETURNED',calls=counts)
 assert original['lifecycle']==expected_flows
 return dict(status='SAVED_OBSERVATIONS_PASS',original_returns=count,phases=dict(phases),entries=dict(entries),
  retained_allocation_flows=17,retained_flow_calls=539,isolated_calls=count-539,
  unchanged_directory_returns=509,regular_golden_returns=181,seek_golden_returns=152,
  regular_continuous_returns=42,seek_continuous_returns=48,versioned_legacy_seek_returns=1,
  prior_matrix_returns=932,unchanged_prior_matrix_returns=930,versioned_prior_matrix_returns=2,
  lifted_read_golden_returns=689,versioned_known_nonread_golden_returns=3,read_continuous_returns=48,
  standalone_read_entry_returns=0,dispatcher_entry_returns=1468,
  original_routed_matrix_returns=1669,compact_directory_error_returns=135,
  original_read_steps_through_dispatch=23,old_owner_setup_returns_in_read_flows=25,
  replacement_manifest=regular_model.dispatch_cases.replacement_manifest(),supplemental_215_returns=0,
  all_four_full_buffers_and_guards=True,only_declared_caller_writes_rechecked=True,
  new_native_calls=0,new_library_loads=0,new_compiler_processes=0,actual_usercopy_calls=0,
  privileged_calls=0,guest_executions=0)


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
 return dict(retained_flow_calls=539,required_retained_allocation_flows=17,
  prior_matrix_calls=932,unchanged_prior_matrix_returns=930,versioned_prior_matrix_returns=2,
  lifted_read_golden_calls=689,versioned_known_nonread_golden_returns=3,new_read_retained_flow_calls=48,
  required_new_read_retained_flows=2,required_new_read_entries_in_flows=23,required_old_owner_setup_entries_in_read_flows=25,
  dispatch_read_view_indices=[0,1,3],owner_operation_system_unchanged=True,
  standalone_read_subject_entry_calls=0,required_dispatcher_calls=1468,
  original_routed_matrix_calls=1669,compact_directory_error_isolated_calls=135,required_isolated_calls=1265,
  compact_directory_error_retained_flow_calls=0,compact_directory_error_read_provider_calls=0,
  replacement_manifest=regular_model.dispatch_cases.replacement_manifest(),
  supplemental_215_scope='published producer source suite; no calls in this host matrix',
  unchanged_directory_calls=509,unchanged_directory_flow_calls=401,
  regular_golden_calls=181,new_seek_golden_calls=152,
  regular_retained_flow_calls=42,new_seek_retained_flow_calls=48,
  required_regular_retained_flows=2,required_new_seek_retained_flows=2,
  excluded_old_unsupported_seek_goldens=8,versioned_legacy_zero_set_returns=1,
  original_fixture_specs=34,original_protocol_refusals=53,original_protocol_positive_steps=3,
  isolated_preconditions='independent model-established owner/system states, never native setup credit',
  stat_output_prefix_bytes=144,required_output_root_bytes=4096,complete_context_bytes=1336192,
  complete_system_bytes=122880,four_continuous_allocations=True,
  native_setup_credit_scope='only seventeen retained lifecycle sequences, including six regular/seek/read sequences',
  fixture_protocol_initialization='exact inactive poison or already FRESH; active protocol never erased',
  actual_usercopy_calls=0,scripted_completion_fields_only=True,
  synthetic_comparison_controls=47,retained_observer_controls=36,retained_routed_observer_controls=44,
  new_compact_directory_error_controls=3,required_negative_loader_controls=2,
  ordinary_only=True,physical_grants_or_allocator_transitions_qualified=False,
  actual_usercopy_or_syscall_capture_qualified=False,guest_executions=0,
  default_runtime_adopted=False,full_linux_acceptance='HOLD')

def require_graph(graph,build):
 assert build.SCHEMA=='heptakernel.ext2-regular-fd-read-dispatch-v1-enumeration-native.v1'
 assert build.LINK_SCHEMA=='heptakernel.ext2-regular-fd-read-dispatch-v1-enumeration-static-link.v1'
 assert graph['schema']==build.SCHEMA and graph['status']=='COMPILED'
 c=graph['binding']['composition']
 assert (c['objects'],c['records'],c['relocations'],c['export_count'],c['metadata_bytes'])==(7,18,7,11,5984)
 assert 'active_enumeration_contract' in graph['binding'] and 'active_regular_read_dispatch_owner_contract' in graph['binding']
 assert 'active_read_provider_contract' in graph['binding']
 assert graph['binding']['retained_read_provider_export']==regular_model.READ_PROVIDER
 assert graph['binding']['read_provider_external_imports']==[]
 assert graph['binding']['read_dispatcher_connection_declared'] is True
 assert graph['binding']['six_non_owner_role_contracts_unchanged'] is True
 exports=list(name for role in build.LINK_ORDER for name in build.ROLE_EXPORTS[role])
 assert exports==c['exports'] and len(exports)==len(set(exports))==11
 assert set(OPS)<=set(exports)
 assert graph['subject_host_calls']==graph['privileged_subject_operations']==graph['guest_executions']==0
 return exports

def main():
 assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'Requires python -I -S -B'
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
   sources=snapshot(O,include_graph=False)
   fixtures,provenance=legacy.linear.image_reference();assert len(fixtures)==6
   report.update(mode='source-only',model=model_checks(fixtures),fixture_provenance=provenance,
    oracle_binding=oracle_binding(),observation_controls=observation_controls(),source_inputs=sources)
   verify_sources(sources,O)
   assert not PROCESS_EVENTS and not NATIVE_EVENTS
  else:
   AUDIT_PHASE='graph-verification'
   import ext2_regular_fd_read_dispatch_v1_enumeration_build_support as build
   if args.verify_only:
    original_path=Path(args.verify_only).resolve();original_raw=original_path.read_bytes();original=json.loads(original_raw)
    assert original['schema']==SCHEMA and original['status']=='PASS' and original['mode']=='native'
    assert original['qualification']==qualification() and original['calls_finalized'] is True
    verify_artifacts(original)
    graph_raw=checked(original['graph_report']);graph=json.loads(graph_raw);require_graph(graph,build);build.verify(graph)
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
    require_graph(graph,build);build.verify(graph)
    sources=snapshot(O)
    fixtures,provenance=legacy.linear.image_reference();assert len(fixtures)==6
    report.update(mode='native',source_inputs=sources,graph_report=identity(graph_path),
     fixture_provenance=provenance,oracle_binding=oracle_binding(),model=model_checks(fixtures),
     observation_controls=observation_controls())
    save(O/'report.json',report)
    library=Path(graph['graph']['linked']['path']);AUDIT_PHASE='native'
    report['load_controls']=load_boundary_controls(graph,O,report)
    exports=require_graph(graph,build)
    with frozen_library(library,O,report,export_names=exports) as (functions,receipt):
     complete_text=checked(receipt['loaded_text']);loaded_address=int(receipt['loaded_text_base'],16)
     def text_check():assert ctypes.string_at(loaded_address,len(complete_text))==complete_text
     campaign=Campaign(O,functions,counts,text_check);report['lifecycle']=campaign.flows
     try:campaign.execute(fixtures)
     finally:campaign.close()
    report['calls_finalized']=True
    assert counts['attempted']==counts['returned']==sum(counts['entries'].values())==report['model']['total_model_calls']
    assert counts['attempted_entries']==counts['entries']==report['model']['entries']
    assert counts['attempted_phases']==counts['phases']==report['model']['phases']
    assert len(report['lifecycle'])==17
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
   project_reads_include_full_input_snapshot=True,explicit_model_input_count=len(MODEL_INPUTS))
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
