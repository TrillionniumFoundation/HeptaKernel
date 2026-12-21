#!/usr/bin/env python3
"""Independent execution review of the fixed normalized-open candidate."""
from __future__ import annotations
import argparse, collections, copy, ctypes as C, hashlib, json, os
from pathlib import Path
import platform, struct, sys, tempfile, traceback
if sys.flags.optimize or not __debug__:
 raise SystemExit('Independent native review requires Python assertions')

ROOT=Path('/home/qq/heptakernel-2a79-20261221/open-increment/source')
WORK=Path('/home/qq/heptakernel-2a79-20261221/open-review')
parser=argparse.ArgumentParser()
parser.add_argument('--graph-dir',type=Path,required=True)
parser.add_argument('--output',type=Path,required=True)
options=parser.parse_args()
GRAPH=options.graph_dir.resolve()
OUTPUT=options.output.resolve()
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools'),str(ROOT)]
import test_x86_vfs_open_syscalls as base
U64=(1<<64)-1
HIGH=0xa5c31f4800000000
DIRECTORY=65536
CREATE=64
NAMES=(b'alpha',b'beta',b'///alpha',b'//beta',b'alpha/',b'alpha//',
 b'///beta////',b'alpha/child',b'alpha/.',b'alpha/..',b'alpha////missing',
 b'missing',b'missing///',b'///missing/alpha',b'alpha_suffix',b'.hidden')
FLAGS=(0,1,2,512,1024,524288,514,65536,66048,65538,65600,66112,589888)
PAYLOADS={'alpha':b'abcdef','beta':b'UVWXYZ'}

def digest(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
 p=Path(path).resolve(); raw=p.read_bytes()
 return dict(path=str(p),bytes=len(raw),sha256=digest(raw))

def invoke(function,roots):
 buffers=[C.create_string_buffer(b'G'*32+bytes(root)+b'Z'*32,len(root)+64) for root in roots]
 args=[]
 for buffer,root in zip(buffers,roots):args.extend((C.addressof(buffer)+32,len(root)))
 answer=int(function(*args))
 after=[]
 for root,buffer in zip(roots,buffers):
  raw=buffer.raw
  assert raw[:32]==b'G'*32 and raw[-32:]==b'Z'*32, 'exterior canary mutation'
  after.append(raw[32:32+len(root)])
 return answer,after

def path_answer(model,name,flags):
 flags &= 0xffffffff
 if flags & (DIRECTORY|CREATE)==(DIRECTORY|CREATE):return -22
 parts=name.lstrip(b'/').split(b'/',1)
 inode={b'alpha':1,b'beta':2}.get(parts[0])
 if inode is None:return -2
 if len(parts)>1 or flags&DIRECTORY:return -20
 return base.expected_open(model,inode,flags,active=0)

def main():
 OUTPUT.mkdir(parents=True,exist_ok=False)
 report=dict(schema='heptakernel.independent-open-normalized-review.v1',status='FAIL',
   output=str(OUTPUT),native_calls=0,linux_calls=0,guest_executions=0,
   pinned_linux_executions=0,default_runtime_selected=False,full_linux_acceptance='HOLD',
   root_bytes_compared=['complete request','complete user/arena','complete canonical/pin','all exterior canaries'],
   method='Independent path decision table; existing independent descriptor/O_TRUNC state model; actual raw Linux openat; direct owner and complete linked dispatcher',
   groups={},records=[],host=dict(system=platform.system(),machine=platform.machine(),release=platform.release()),
   limitations=['bounded regular-file namespace profile','host Linux is not pinned reference Linux','no default kernel selection or guest execution in this independent review'])
 def save():
  (OUTPUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
 try:
  assert sys.platform=='linux' and os.uname().machine=='x86_64'
  build=json.loads((GRAPH/'report.json').read_bytes())
  assert build['status']=='COMPILED' and build['graph']['prelink']['objects']==32
  assert build['replaced_index']==3 and build['unchanged_dependency_objects']==31
  library=GRAPH/'admission/linked/native_linux_vfs_dispatch.so'
  inputs=[Path(__file__).resolve(),ROOT/'src/x86_vfs_open_normalized.hepta',
    ROOT/'tools/author_x86_vfs_open_normalized.py',ROOT/'tests/test_x86_vfs_open_syscalls.py',
    ROOT/'tests/test_guest_open_otrunc_native.py',GRAPH/'report.json',GRAPH/'objects/normalized.o',library,
    ROOT/'tests/vfs_open_normalized_build_support.py',ROOT/'tests/test_vfs_open_normalized_contract.py']
  before=[identity(p) for p in inputs]
  assert before[1]['sha256']=='88f72420ec33f773e7cded6e38d2d113aff892b3ab7226d208fd2c907ecf35f2'
  assert before[2]['sha256']=='2f0d73e51b4683c57c66548a8210603d10fb8380521290a8e267925d8340cef2'
  assert before[6]['sha256']=='469a6cbad7fe1f659d8cc383cb4c7f3c51851ca8c3028e4530e633e6dfff9e3d'
  assert before[7]['sha256']=='223d02aa296dc5f50e4cb9899a0f0c3b352694d8392d2f0c30c42fd8ffa26342'
  assert before[7]==build['linked_library']
  graph_paths=build['graph']['object_paths']
  graph_before=[identity(p) for p in graph_paths]
  assert [r['sha256'] for r in graph_before]==build['graph']['object_sha256']==build['graph']['prelink']['admitted_object_sha256']
  build_sources=build['source_inputs']
  assert all(identity(row['path'])==row for row in build_sources.values())
  oracle_paths=sorted({Path(module.__file__).resolve() for module in tuple(sys.modules.values())
    if getattr(module,'__file__',None) and Path(module.__file__).resolve().is_relative_to(ROOT)
    and Path(module.__file__).resolve().is_file()})
  oracle_inputs=[identity(p) for p in oracle_paths]
  report.update(inputs=before,graph_objects=graph_before,build_source_inputs=build_sources,
    oracle_python_inputs=oracle_inputs,unchanged_dependency_objects=31,replaced_index=3)
  save();print('Frozen inputs; starting direct-owner and complete-router execution',flush=True)
  loaded=C.CDLL(str(library))
  owner=loaded.vfs_open_syscalls;owner.argtypes=[C.c_void_p,C.c_size_t]*3;owner.restype=C.c_int32
  router=loaded.native_linux_vfs_dispatch;router.argtypes=[C.c_void_p,C.c_size_t]*3;router.restype=C.c_int64
  libc=C.CDLL(None,use_errno=True);libc.syscall.restype=C.c_long
  groups=collections.Counter();success=collections.Counter();refusal=collections.Counter()
  def check(label,name,flags,*,pointer=None,directory=-100,nr=257,wanted=None):
   model=base.occupied(5,True)
   initial=base.state(model,0)
   q,user=base.request(name+b'\0',flags=flags,directory=directory,pointer=pointer,nr=nr,seed=713)
   expected=path_answer(model,name,flags) if wanted is None else wanted
   final=base.state(model,0)
   if expected<0:assert final==initial
   roots=[q,user,initial]; desired=[q,user,final]
   result,after=invoke(owner,roots)
   assert (result,after)==(expected,desired),(label,name,flags,pointer,directory,nr,'owner',result,expected)
   groups['owner/'+label]+=1;report['native_calls']+=1
   (success if result>=0 else refusal)['owner']+=1
   entry=dict(group=label,path=name.decode(),flags=flags,pointer=pointer,directory=directory,nr=nr,
    expected=expected,owner=result,before=[digest(r) for r in roots],after=[digest(r) for r in after])
   if nr==257:
    routed=[q,user+b'R'*96,initial]
    routed_expected=[q,user+b'R'*96,final]
    result,after=invoke(router,routed)
    assert (result,after)==(expected,routed_expected),(label,name,flags,pointer,directory,nr,'router',result,expected)
    groups['router/'+label]+=1;report['native_calls']+=1
    (success if result>=0 else refusal)['router']+=1
    entry.update(router=result,router_after=[digest(r) for r in after])
   report['records'].append(entry)
   if len(report['records'])%32==0:save()
   return expected,model
  oldcwd=Path.cwd()
  with tempfile.TemporaryDirectory(prefix='linux-open-',dir=WORK/'tmp') as temporary:
   os.chdir(temporary)
   try:
    for name in NAMES:
     for low in FLAGS:
      for high in (0,HIGH):
       flags=low|high
       for filename,data in PAYLOADS.items():Path(filename).write_bytes(data)
       expected,model=check('linux-matrix',name,flags)
       leading=len(name)-len(name.lstrip(b'/'))
       host=name if not leading else b'/'*leading+os.fsencode(temporary).lstrip(b'/')+b'/'+name.lstrip(b'/')
       buffer=C.create_string_buffer(host+b'\0')
       C.set_errno(0)
       fd=libc.syscall(C.c_long(257),C.c_ulonglong(HIGH|0xffffff9c),
         C.c_void_p(C.addressof(buffer)),C.c_ulonglong(flags),C.c_ulonglong(0o600))
       actual=-C.get_errno() if fd<0 else 0
       if fd>=0:os.close(fd)
       assert actual==(0 if expected>=0 else expected),(name,flags,'linux',actual,expected)
       if expected<0:
        assert all(Path(filename).read_bytes()==data for filename,data in PAYLOADS.items())
       for filename,inode in zip(PAYLOADS,model.inodes):
        assert Path(filename).read_bytes()==bytes(inode[2][:inode[1]]),(name,flags,'file bytes',filename)
       report['linux_calls']+=1
       (success if actual>=0 else refusal)['linux']+=1
       report['records'][-1].update(linux=actual)
   finally:os.chdir(oldcwd)
  for number in (0,2,(1<<32)|257,(1<<63)|257,U64):
   check('full-u64-number',b'alpha',DIRECTORY|CREATE,pointer=U64,nr=number,wanted=-38)
  for pointer in (0,1,base.BASE-1,base.BASE+4096,1<<47,1<<63,U64):
   for flags in (0,2,DIRECTORY,DIRECTORY|CREATE):
    check('full-u64-pointer',b'alpha',flags,pointer=pointer,wanted=-22 if flags==DIRECTORY|CREATE else -14)
  for directory in (0xffffff9c,HIGH|0xffffff9c,U64-99):
   check('low32-dirfd',b'alpha',0,directory=directory)
  for directory in (0,7,U64):
   check('absolute-ignores-dirfd',b'////beta',0,directory=directory)
  assert report['native_calls']==905 and report['linux_calls']==416
  assert sum(v for k,v in groups.items() if k.startswith('owner/'))==455
  assert sum(v for k,v in groups.items() if k.startswith('router/'))==450
  assert dict(success)==dict(owner=62,router=62,linux=56)
  assert dict(refusal)==dict(owner=393,router=388,linux=360)
  assert [identity(p) for p in inputs]==before
  assert [identity(p) for p in graph_paths]==graph_before
  assert all(identity(row['path'])==row for row in build_sources.values())
  assert [identity(p) for p in oracle_paths]==oracle_inputs
  report.update(status='PASS',groups=dict(groups),success=dict(success),refusal=dict(refusal),
   immutable_inputs_readback=True,all_rejections_preserved_complete_roots=True,
   all_successes_matched_independent_state_model=True,linux_matrix_all_equal=True)
 except BaseException as error:
  report.update(error=repr(error),traceback=traceback.format_exc())
  raise
 finally:save()
 print(json.dumps({k:report[k] for k in ('status','native_calls','linux_calls','groups','success','refusal','guest_executions','default_runtime_selected')}))

if __name__=='__main__':main()
