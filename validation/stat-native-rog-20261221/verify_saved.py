#!/usr/bin/env python3
"""Verify all saved evidence bytes and optionally replay the two original stat traces."""
from pathlib import Path,PurePosixPath
import argparse,hashlib,importlib,json,lzma,os,re,sys,tarfile,tempfile,time
assert not sys.flags.optimize and __debug__
SOURCE_ROOT='/home/qian-qi/heptakernel-279157f5dc56/fresh-getcwd102-rog-source'
BASE='/home/qian-qi/heptakernel-279157f5dc56'
REPORTS={
 'pathname-stat':(BASE+'/stat-native-behavior-rog-r1/report.json',80018,'4ae7100d34796f601343352b1f47efb51874ef1fa9d9cb5aa01d913c287a087d',18671),
 'newfstatat':(BASE+'/newfstatat-native-behavior-rog-r1/report.json',134486,'42343585229905d1a0b61f6609495538ee1554ca15ab9b51ff6d33b3ccad531c',14715)}
TESTS={'tests/test_x86_vfs_path_stat.py':'464a5224134757ff4983f0be4b10aa60ac60a8d42bc8aa94e9a4704759a1dd70',
 'tests/test_x86_vfs_newfstatat.py':'6cb42036a3770d1c3beba25fffb1574b633cce6f7a24fed30fea50b843469ae9'}
def strict(pairs):
 out={}
 for key,value in pairs:
  assert key not in out,('duplicate JSON key',key);out[key]=value
 return out
def read_json(data):return json.loads(data,object_pairs_hook=strict)
def identity(path):
 p=Path(path);h=hashlib.sha256();count=0
 with p.open('rb') as stream:
  while data:=stream.read(1048576):h.update(data);count+=len(data)
 return dict(path=str(p),bytes=count,sha256=h.hexdigest())
def member_path(path):return 'payload/'+str(path).lstrip('/')
def safe_name(name):
 assert not name.startswith('/') and '\\' not in name and str(PurePosixPath(name))==name
 assert all(x not in ('','..','.') for x in PurePosixPath(name).parts)
 return name
class Reader:
 def __init__(self,stream):self.stream=stream;self.sha=hashlib.sha256();self.count=0
 def read(self,size=-1):
  data=self.stream.read(size);self.sha.update(data);self.count+=len(data);return data
def verify(archive,expected_sha,work):
 observed={};manifest=None;manifest_bytes=None
 archive_id=identity(archive);assert archive_id['sha256']==expected_sha
 with lzma.open(archive,'rb') as xz:
  reader=Reader(xz)
  with tarfile.open(fileobj=reader,mode='r|') as tar:
   for member in tar:
    name=safe_name(member.name)
    assert name not in observed and member.isfile() and not member.issparse()
    assert not member.linkname and not(member.mode&0o6000)
    stream=tar.extractfile(member);assert stream is not None
    h=hashlib.sha256();count=0;chunks=[]
    target=work/name
    if work:target.parent.mkdir(parents=True,exist_ok=True)
    output=target.open('xb') if work else None
    try:
     while data:=stream.read(1048576):
      h.update(data);count+=len(data)
      if output:output.write(data)
      if name=='MANIFEST.json':chunks.append(data)
    finally:
     if output:output.close()
    assert count==member.size
    observed[name]=dict(bytes=count,sha256=h.hexdigest(),mode=member.mode)
    if name=='MANIFEST.json':
     manifest_bytes=b''.join(chunks);manifest=read_json(manifest_bytes)
  while reader.read(1048576):pass
  tar_identity=dict(bytes=reader.count,sha256=reader.sha.hexdigest())
 assert manifest and manifest['schema']=='heptakernel.stat-native-evidence-manifest.v1'
 assert set(observed)==set(manifest['files'])|{'MANIFEST.json'}
 for name,row in manifest['files'].items():
  assert observed[name]['bytes']==row['bytes'] and observed[name]['sha256']==row['sha256'],name
  assert observed[name]['mode']==row['mode'],name
 assert identity(archive)==archive_id
 return manifest,dict(archive=archive_id,tar_stream=tar_identity,regular_members=len(observed),
  payload_files=len(manifest['files']),payload_bytes=sum(v['bytes'] for v in manifest['files'].values()),
  manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
  all_member_bytes_hashes_modes_match=True,no_links_duplicates_missing_extra_or_traversal=True)
def replay(work,manifest):
 def bound(path):
  name=member_path(path);assert name in manifest['files'];return work/name
 def checked(item):
  p=bound(item['path']);actual=identity(p)
  assert actual['bytes']==item['bytes'] and actual['sha256']==item['sha256'],item['path']
  return p
 bindings=read_json((work/'source-path-bindings.json').read_bytes())
 assert bindings['source_root']==SOURCE_ROOT
 frozen=work/'frozen-source';frozen.mkdir()
 for relative,row in bindings['files'].items():
  safe_name(relative);original=row['original']
  assert original['path']==SOURCE_ROOT+'/'+relative
  copies=row['archive_copies'];assert copies
  first=None
  for name in copies:
   assert name in manifest['files']
   data=(work/name).read_bytes()
   assert len(data)==original['bytes'] and hashlib.sha256(data).hexdigest()==original['sha256']
   if first is None:first=data
   else:assert first==data
  target=frozen/relative;target.parent.mkdir(parents=True,exist_ok=True)
  with target.open('xb') as stream:stream.write(first)
 for relative,sha in TESTS.items():assert hashlib.sha256((frozen/relative).read_bytes()).hexdigest()==sha
 events=[]
 def audit(event,args):
  if event=='ctypes.dlopen':
   events.append(dict(event=event,library=args[0]))
   assert args[0] is None,'saved replay may not load a native payload'
  assert event not in ('subprocess.Popen','os.system','os.exec','os.posix_spawn'),'saved replay may not launch a process'
 sys.addaudithook(audit)
 sys.path[:0]=[str(frozen/'tests'),str(frozen/'tools')]
 pathmod=importlib.import_module('test_x86_vfs_path_stat')
 newmod=importlib.import_module('test_x86_vfs_newfstatat')
 assert Path(pathmod.__file__).resolve()==(frozen/'tests/test_x86_vfs_path_stat.py').resolve()
 assert Path(newmod.__file__).resolve()==(frozen/'tests/test_x86_vfs_newfstatat.py').resolve()
 results={}
 for name,(path,size,sha,count) in REPORTS.items():
  p=bound(path);raw=p.read_bytes();assert len(raw)==size and hashlib.sha256(raw).hexdigest()==sha
  report=read_json(raw);assert report['status']=='PASS' and report['native_calls']==count
  assert report['scope']['guest_boots']==0 and report['runtime_qualified'] is False
  checked(report['compiled_build_report'])
  for row in report['frozen_native_files'].values():checked(row)
  checked(report['executed_native']['object']);checked(report['executed_native']['shared_library'])
  trace=checked(report['trace'])
  result=pathmod.replay_trace(trace) if name=='pathname-stat' else newmod.replay_trace(trace,checked(report['root_blobs']))
  assert result==report['trace_replay']
  assert result['records']==count and result['additional_native_calls']==0
  results[name]=result
 origins={}
 for name,module in list(sys.modules.items()):
  filename=getattr(module,'__file__',None)
  if not filename:continue
  p=Path(filename).resolve()
  if not p.is_relative_to(frozen):continue
  relative=str(p.relative_to(frozen));assert relative in bindings['files']
  actual=identity(p);expected=bindings['files'][relative]['original']
  assert actual['sha256']==expected['sha256'] and actual['bytes']==expected['bytes']
  origins[name]=dict(relative=relative,original_source_path=expected['path'],sha256=actual['sha256'])
 for relative,row in bindings['files'].items():
  actual=identity(frozen/relative)
  assert actual['bytes']==row['original']['bytes'] and actual['sha256']==row['original']['sha256']
 return dict(status='PASS',campaigns=results,records=sum(v['records'] for v in results.values()),
  module_origins=origins,loader_events=events,restored_source_files=len(bindings['files']),
  same_original_oracle_replay=True,additional_native_calls=0,new_compilations=0,guest_executions=0,
  original_producer_verifier_rerun=False,full_linux_acceptance='HOLD')
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--archive',type=Path,required=True)
 parser.add_argument('--sha256',required=True)
 parser.add_argument('--output',type=Path,required=True)
 parser.add_argument('--replay',action='store_true')
 args=parser.parse_args();assert re.fullmatch('[0-9a-f]{64}',args.sha256)
 args.output.parent.mkdir(parents=True,exist_ok=True);assert not args.output.exists()
 result=dict(schema='heptakernel.stat-native-saved-evidence-readback.v1',status='FAIL',started_unix=time.time())
 try:
  with tempfile.TemporaryDirectory(prefix='stat-saved-',dir=args.output.parent) as temporary:
   work=Path(temporary)
   manifest,proof=verify(args.archive,args.sha256,work)
   result['archive_readback']=proof
   if args.replay:result['saved_replay']=replay(work,manifest)
   result.update(status='PASS',new_native_calls=0,new_compilations=0,guest_executions=0,
    whole_runtime_qualified=False,full_linux_acceptance='HOLD')
 except BaseException as error:
  result['error']=repr(error);raise
 finally:
  result['elapsed_seconds']=time.time()-result['started_unix']
  with args.output.open('x') as stream:json.dump(result,stream,sort_keys=True,indent=2);stream.write('\n')
 print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
