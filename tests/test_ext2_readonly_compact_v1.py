#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact ordinary original/compact ext2 differential with saved guarded bytes."""
from __future__ import annotations
import argparse,ast,ctypes,hashlib,inspect,json,platform,shutil,sys,time,types
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_ext2_readonly as original
import author_ext2_readonly_compact_v1 as author
import check_disk_init_boot_stack as stack
from hia_link_views_support import abi_records
fixtures=original.fixtures
SOURCE=ROOT/'src/ext2_readonly_compact_v1.hepta'
ABI=ROOT/'compatibility/ext2-readonly-compact-v1-abi.json'
ORACLE_SHA256='6d66aafc7eed956654f31d31699f54eb6c5b731f2f636ae88f04ef5a8716a23e'
MATRIX=((1024,128,0),(1024,256,1),(2048,128,1),(4096,256,1))
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
 path=Path(path).resolve();raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def write_json(path,value):
 path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
 path.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def strict_json(raw):
 def pairs(items):
  result={}
  for key,value in items:
   assert key not in result,('duplicate JSON key',key)
   result[key]=value
  return result
 def nonfinite(value):raise ValueError('Nonfinite JSON value: '+value)
 return json.loads(raw,object_pairs_hook=pairs,parse_constant=nonfinite)
def source_binding():
 raw=author.ORIGINAL.read_bytes();candidate=SOURCE.read_bytes()
 assert sha(Path(original.__file__).read_bytes())==ORACLE_SHA256
 assert candidate==author.generate(raw) and ABI.read_bytes()==author.contract(raw,candidate)
 assert author.restore(candidate,raw)==raw
 assert b'import ' not in candidate and b'x86.' not in candidate
 assert b'buffer.address' not in candidate and b'mmio.' not in candidate
 return dict(original=identity(author.ORIGINAL),candidate=identity(SOURCE),abi=identity(ABI),
  oracle=identity(Path(original.__file__)),author=identity(Path(author.__file__)),
  exact_original_public_inverse=True,unchanged_helpers=18)
def source_paths():
 paths={SOURCE,ABI,author.ORIGINAL,author.OLD_ABI,Path(original.__file__).resolve(),
  Path(author.__file__).resolve(),Path(__file__).resolve(),ROOT/'tools/ext2_readonly.mk',ROOT/'tools/ext2_readonly_compact_v1.mk',ROOT/'docs/ext2-readonly-compact-v1.md',
  ROOT/'compatibility/hia-link-views-toolchain-lock.json',*stack.source_paths()}
 pending=[p for p in paths if p.suffix=='.py'];seen=set()
 while pending:
  path=pending.pop().resolve()
  if path in seen:continue
  assert path.is_relative_to(ROOT) and path.is_file();seen.add(path)
  for node in ast.walk(ast.parse(path.read_bytes())):
   names=[]
   if isinstance(node,ast.Import):names=[v.name for v in node.names]
   elif isinstance(node,ast.ImportFrom) and node.module:names=[node.module]
   for name in names:
    suffix=Path(*name.split('.')).with_suffix('.py')
    for candidate in (ROOT/suffix,ROOT/'tests'/suffix,ROOT/'tools'/suffix):
     if candidate.is_file():pending.append(candidate)
 return sorted(paths|seen)
def snapshot_sources(output):
 snapshots={str(p.relative_to(ROOT)):p.read_bytes() for p in source_paths()}
 for name,raw in snapshots.items():
  p=output/'source-inputs'/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
 return snapshots
def check_sources(snapshots):
 for name,raw in snapshots.items():assert (ROOT/name).read_bytes()==raw,('source changed',name)

def measure_stack(library):
 library=Path(library).resolve();before=identity(library);parsed=stack.elf(library.read_bytes())
 section=parsed['sections']['.text'];symbols={name:row['value'] for name,row in parsed['symbols'].items()}
 decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
 decoder_id=identity(decoder);policy=stack.load_policy()
 assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
 instructions=stack.decode(section['data'],section['address'],decoder)
 analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
 bound=analyzer.function(symbols['f0']);assert bound['return_sites']>0 and not analyzer.handoff_sites
 complete=bound['bytes']+8;required=3*complete+4096
 assert required<=65536
 measured=dict(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,
  required_stack_bytes=required,reachable_functions=len(analyzer.functions),critical_chain=bound['chain'])
 assert identity(library)==before and identity(decoder)==decoder_id
 return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),
  decoder=decoder_id,exports={'f0':measured},maximum_export='f0',required_stack_bytes=required,
  fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
  standalone_only=True,complete_transitive_helpers_analyzed=True,
  ordinary_ext2_path_included=True,full_runtime_boot_stack_proof_required=True,
  actual_runtime_boot_stack_not_proved_here=True)
def native_build(output,compiler_dir):
 libraries={};receipts={}
 for kind,source in [('original',author.ORIGINAL),('candidate',SOURCE)]:
  globals_copy=dict(original.native_build.__globals__);globals_copy['SOURCE']=source
  builder=types.FunctionType(original.native_build.__code__,globals_copy,
   original.native_build.__name__,original.native_build.__defaults__,original.native_build.__closure__)
  assert builder.__code__ is original.native_build.__code__
  shared,receipt=builder(output/kind,compiler_dir)
  libraries[kind]=shared;receipts[kind]=receipt
 original_abi=abi_records(output/'original/native-0.o')
 candidate_abi=abi_records(output/'candidate/native-0.o')
 assert original_abi==candidate_abi
 assert len(candidate_abi)==1 and candidate_abi[0]['name']=='f0'
 assert candidate_abi[0]['parameters']==[6,6,7] and candidate_abi[0]['register_words']==6
 proofs={kind:measure_stack(shared) for kind,shared in libraries.items()}
 report=dict(original=receipts['original'],candidate=receipts['candidate'],
  original_builder_source_sha256=sha(inspect.getsource(original.native_build).encode()),
  native_builder_code_reused=True,only_builder_global_override='SOURCE',
  equal_public_abi=original_abi,stack=proofs,compiler_invocations=4,
  standalone_stack_reduction_bytes=proofs['original']['exports']['f0']['with_one_call_return_bytes']
    -proofs['candidate']['exports']['f0']['with_one_call_return_bytes'])
 write_json(output/'native-report.json',report)
 return libraries,report
class Blobs:
 def __init__(self,output):self.directory=output/'guarded-roots';self.directory.mkdir(exist_ok=False);self.cache={}
 def save(self,raw):
  digest=sha(raw)
  if digest in self.cache:
   value=self.cache[digest];assert value['bytes']==len(raw)
   return value
  p=self.directory/(digest+'.bin');p.write_bytes(raw)
  value=dict(path=str(p),bytes=len(raw),sha256=digest);self.cache[digest]=value
  return value
def roots_from_pointers(args):
 ip,il,rp,rl,op,ol=map(int,args)
 assert min(ip,rp,op)>32 and min(il,rl,ol)>=0
 return {'image':ctypes.string_at(ip-16,il+32),
         'request':ctypes.string_at(rp-7,rl+18),
         'output':ctypes.string_at(op-13,ol+32)}
def check_guarded_inputs(roots,extents):
 il,rl,ol=extents;canary=original.CANARY
 assert len(roots['image'])==il+32 and roots['image'][:16]==roots['image'][-16:]==canary*16
 assert len(roots['request'])==rl+18 and roots['request'][:7]==canary*7 and roots['request'][-11:]==canary*11
 assert len(roots['output'])==ol+32 and roots['output'][:13]==canary*13 and roots['output'][-19:]==canary*19
class Paired:
 def __init__(self,functions,output):
  self.functions=functions;self.blobs=Blobs(output);self.records=[];self.active_fixture=None
 def __call__(self,*args):
  assert len(args)==6;extents=list(map(int,args[1::2]))
  before=roots_from_pointers(args);check_guarded_inputs(before,extents)
  original_value=int(self.functions['original'](*args));original_after=roots_from_pointers(args)
  check_guarded_inputs(original_after,extents)
  assert original_after['image']==before['image'] and original_after['request']==before['request']
  ctypes.memmove(int(args[4])-13,before['output'],len(before['output']))
  assert roots_from_pointers(args)==before
  candidate_value=int(self.functions['candidate'](*args));candidate_after=roots_from_pointers(args)
  check_guarded_inputs(candidate_after,extents)
  assert candidate_after['image']==before['image'] and candidate_after['request']==before['request']
  record=dict(index=len(self.records),fixture=self.active_fixture,extents=extents,
   prefixes=[16,7,13],suffixes=[16,11,19],original_return=original_value,candidate_return=candidate_value,
   before={name:self.blobs.save(raw) for name,raw in before.items()},
   original_after={name:self.blobs.save(raw) for name,raw in original_after.items()},
   candidate_after={name:self.blobs.save(raw) for name,raw in candidate_after.items()})
  self.records.append(record)
  assert candidate_value==original_value,('return mismatch',record['index'],original_value,candidate_value)
  assert candidate_after==original_after,('full root mismatch',record['index'])
  return candidate_value

def guard_child(kind,shared,image_path,report_path):
 report_path=Path(report_path);output=report_path.parent;output.mkdir(parents=True,exist_ok=False)
 blobs=Blobs(output);records=[]
 def binder(path):
  native=original.bind(path)
  def observed(*args):
   assert len(args)==6;extents=list(map(int,args[1::2]))
   before={name:ctypes.string_at(int(pointer)-32,int(length)+32)
    for name,pointer,length in zip(('image','request','output'),args[::2],args[1::2])}
   value=int(native(*args))
   after={name:ctypes.string_at(int(pointer)-32,int(length)+32)
    for name,pointer,length in zip(('image','request','output'),args[::2],args[1::2])}
   assert all(raw[:32]==original.CANARY*32 for raw in before.values())
   assert all(raw[:32]==original.CANARY*32 for raw in after.values())
   assert after['image']==before['image'] and after['request']==before['request']
   records.append(dict(index=len(records),kind=kind,extents=extents,result=value,
    before={name:blobs.save(raw) for name,raw in before.items()},
    after={name:blobs.save(raw) for name,raw in after.items()}))
   return value
  return observed
 globals_copy=dict(original.guard_child.__globals__);globals_copy['bind']=binder
 function=types.FunctionType(original.guard_child.__code__,globals_copy,
  original.guard_child.__name__,original.guard_child.__defaults__,original.guard_child.__closure__)
 assert function.__code__ is original.guard_child.__code__
 function(shared,image_path,output/'original-guard-report.json')
 original_report=strict_json((output/'original-guard-report.json').read_bytes())
 assert original_report['status']=='PASS' and original_report['calls']==len(records)==7
 write_json(output/'records.json',records)
 write_json(report_path,dict(status='PASS',kind=kind,calls=7,original_report=original_report,
  shared=identity(shared),image=identity(image_path),records=identity(output/'records.json'),
  original_guard_code_reused=True,only_guard_global_override='bind observer',
  original_guard_source_sha256=sha(inspect.getsource(original.guard_child).encode()),
  read_only_inputs=True,inaccessible_suffix_pages=True,complete_visible_roots_retained=True))
def load_blob(value,resolve=lambda path:Path(path)):
 path=resolve(value['path']);raw=path.read_bytes()
 assert len(raw)==value['bytes'] and sha(raw)==value['sha256'],('blob identity',path)
 return raw
def compare_guard_reports(first,second,resolve=lambda path:Path(path)):
 a=strict_json(resolve(first['records']['path']).read_bytes())
 b=strict_json(resolve(second['records']['path']).read_bytes())
 assert first['status']==second['status']=='PASS' and first['calls']==second['calls']==len(a)==len(b)==7
 for left,right in zip(a,b):
  assert left['index']==right['index'] and left['extents']==right['extents']
  assert left['result']==right['result']
  for phase in ('before','after'):
   for name in ('image','request','output'):
    l=load_blob(left[phase][name],resolve);r=load_blob(right[phase][name],resolve)
    assert l==r and l[:32]==original.CANARY*32
  for name in ('image','request'):
   assert load_blob(left['before'][name],resolve)==load_blob(left['after'][name],resolve)
   assert load_blob(right['before'][name],resolve)==load_blob(right['after'][name],resolve)
 return dict(status='PASS',cases=7,exact_return_comparison=True,
  complete_before_after_roots_equal=True,visible_prefix_bytes=32,
  inaccessible_suffix_pages_exercised_by_original_guard_child=True)
def exercise(function,manifests,observations):
 totals=dict(calls=0,output_bytes=0,stat_bytes=0,size_feature_calls=0)
 for manifest in manifests:
  label='b'+str(manifest['block_size'])+'-i'+str(manifest['inode_size'])+'-r'+str(manifest['revision'])
  function.active_fixture=label
  observations.append(dict(fixture=label,image_sha256=manifest['image_sha256']))
  calls,compared,stat_compared=original.ordinary_campaign(function,manifest,observations)
  totals['calls']+=calls+original.malformed_campaign(function,manifest,observations)
  totals['output_bytes']+=compared;totals['stat_bytes']+=stat_compared
  if manifest['block_size']==1024 and manifest['revision']==1:
   calls,compared=original.size_feature_campaign(function,manifest,observations)
   totals['calls']+=calls;totals['size_feature_calls']+=calls
   totals['output_bytes']+=compared;totals['stat_bytes']+=compared
 return totals
def artifact_inventory(output):
 return [dict(path=str(path.relative_to(output)),bytes=path.stat().st_size,sha256=sha(path.read_bytes()))
         for path in sorted(output.rglob('*')) if path.is_file() and path!=output/'report.json']
def verify_artifacts(output,items):
 assert len({row['path'] for row in items})==len(items)
 for row in items:
  path=output/row['path'];assert path.resolve().is_relative_to(output.resolve())
  raw=path.read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['sha256'],('artifact',path)
def acquire(output,compiler_dir):
 output.mkdir(parents=True,exist_ok=False)
 report=dict(schema='heptakernel.ext2-readonly-compact-native.v1',status='FAIL',output=str(output),
  default_runtime_adopted=False,full_linux_acceptance='HOLD',guest_calls=0,device_io=False,
  environment=dict(platform=platform.platform(),python=sys.version))
 snapshots={};observations=[];paired=None
 try:
  report['source_binding']=source_binding();snapshots=snapshot_sources(output)
  native=output/'native';native.mkdir()
  libraries,build=native_build(native,compiler_dir)
  report['native']=build;frozen=max(build[k]['frozen_monotonic_ns'] for k in ('original','candidate'))
  manifests=[];manifest_paths=[]
  for block_size,inode_size,revision in MATRIX:
   label='b'+str(block_size)+'-i'+str(inode_size)+'-r'+str(revision)
   manifest=fixtures.generate_image(output/label,block_size,inode_size,revision,frozen_monotonic_ns=frozen)
   manifests.append(manifest);manifest_paths.append(output/label/'manifest.json')
  paired=Paired({kind:original.bind(path) for kind,path in libraries.items()},output)
  totals=exercise(paired,manifests,observations)
  oracle=[row for row in observations if 'label' in row]
  assert totals['calls']==len(paired.records)==len(oracle)
  for record,row in zip(paired.records,oracle):
   record['oracle']=row
   assert record['candidate_return']==row['result']
  guards={};commands=[]
  for kind in ('original','candidate'):
   path=output/('guard-'+kind)/'report.json'
   fixtures.command(output,'guard-'+kind,[sys.executable,'-I','-S','-B',Path(__file__).resolve(),
     '--guard-child',kind,libraries[kind],manifests[0]['image'],path],commands,timeout=180)
   guards[kind]=strict_json(path.read_bytes())
  guard_comparison=compare_guard_reports(guards['original'],guards['candidate'])
  check_sources(snapshots)
  for kind,path in libraries.items():assert sha(path.read_bytes())==build[kind]['shared_sha256']
  report.update(status='PASS',totals=totals,paired_records=len(paired.records),
   actual_native_calls=2*(totals['calls']+7),native_calls_per_implementation=totals['calls']+7,
   compiler_calls=4,guard_comparison=guard_comparison,guard_reports=guards,guard_commands=commands,
   fixtures=[identity(path) for path in manifest_paths],
   sources={name:dict(bytes=len(raw),sha256=sha(raw)) for name,raw in snapshots.items()},
   full_roots_and_returns_equal=True,negative_result_output_mutation=False,input_mutation=False,
   oracle_code_unmodified=True,original_cases_not_removed=True,
   retained_guarded_blob_count=len(paired.blobs.cache))
 except Exception as error:
  report['error']=repr(error);raise
 finally:
  write_json(output/'observations.json',observations)
  write_json(output/'paired-records.json',paired.records if paired else [])
  if report['status']=='PASS':report['artifacts']=artifact_inventory(output)
  write_json(output/'report.json',report)
 print(json.dumps({k:report[k] for k in ('status','paired_records','actual_native_calls','full_linux_acceptance')},sort_keys=True))

def remap(value,old,new):
 if isinstance(value,str) and (value==old or value.startswith(old+'/')):return str(new)+value[len(old):]
 if isinstance(value,list):return [remap(x,old,new) for x in value]
 if isinstance(value,dict):return {k:remap(v,old,new) for k,v in value.items()}
 return value
class Saved:
 def __init__(self,report_path):
  self.output=Path(report_path).resolve().parent
  self.report=strict_json(Path(report_path).read_bytes())
  assert self.report['schema']=='heptakernel.ext2-readonly-compact-native.v1' and self.report['status']=='PASS'
  self.old=self.report['output'];self.active_fixture=None;self.cursor=0
  self.records=strict_json((self.output/'paired-records.json').read_bytes())
 def resolve(self,path):
  value=Path(path);relative=value.relative_to(self.old)
  result=self.output/relative;assert result.resolve().is_relative_to(self.output)
  return result
 def load(self,value):return load_blob(value,self.resolve)
 def __call__(self,*args):
  assert self.cursor<len(self.records);row=self.records[self.cursor]
  assert row['index']==self.cursor and row['fixture']==self.active_fixture
  assert row['extents']==list(map(int,args[1::2])) and row['prefixes']==[16,7,13] and row['suffixes']==[16,11,19]
  before={k:self.load(v) for k,v in row['before'].items()}
  first={k:self.load(v) for k,v in row['original_after'].items()}
  second={k:self.load(v) for k,v in row['candidate_after'].items()}
  assert set(before)==set(first)==set(second)=={'image','request','output'}
  assert roots_from_pointers(args)==before
  for roots in (before,first,second):check_guarded_inputs(roots,row['extents'])
  assert first==second and first['image']==before['image'] and first['request']==before['request']
  assert row['original_return']==row['candidate_return']==row['oracle']['result']
  if row['original_return']>=1<<63:assert first==before
  ctypes.memmove(int(args[4])-13,second['output'],len(second['output']))
  assert roots_from_pointers(args)==second
  self.cursor+=1;return row['candidate_return']
def no_identity_paths(value):
 if isinstance(value,dict):
  if set(value)=={'path','bytes','sha256'}:return {k:v for k,v in value.items() if k!='path'}
  return {k:no_identity_paths(v) for k,v in value.items()}
 if isinstance(value,list):return [no_identity_paths(v) for v in value]
 return value
def verify_native(saved):
 proofs={}
 for kind in ('original','candidate'):
  directory=saved.output/'native'/kind
  receipt=saved.report['native'][kind]
  assert (directory/'native-0.o').read_bytes()==(directory/'native-1.o').read_bytes()
  obj=(directory/'native-0.o').read_bytes();shared=(directory/'ext2_readonly.so').read_bytes()
  assert sha(obj)==receipt['object_sha256'] and sha(shared)==receipt['shared_sha256']
  assert receipt['identical_compiles']==receipt['empty_path_compiles']==2
  assert receipt['no_undefined_symbols'] is True and receipt['linked_text_unchanged'] is True
  source=author.ORIGINAL.read_bytes() if kind=='original' else SOURCE.read_bytes()
  assert (directory/'compiler-input.hepta').read_bytes()==source and sha(source)==receipt['source_sha256']
  text=stack.elf(obj)['sections']['.text']['data']
  assert text==stack.elf(shared)['sections']['.text']['data']==(directory/'object.text').read_bytes()==(directory/'shared.text').read_bytes()
  assert sha(text)==receipt['text_sha256'] and len(text)==receipt['text_bytes']
  assert not (directory/'undefined.stdout').read_bytes()
  assert abi_records(directory/'native-0.o')==saved.report['native']['equal_public_abi']
  compiler=original.bootstrap.validate_compiler(Path(receipt['compiler']['directory']))
  assert compiler==receipt['compiler']
  proofs[kind]=measure_stack(directory/'ext2_readonly.so')
  assert no_identity_paths(proofs[kind])==no_identity_paths(saved.report['native']['stack'][kind])
 return proofs

def replay(report_path,output):
 output.mkdir(parents=True,exist_ok=False)
 result=dict(schema='heptakernel.ext2-readonly-compact-replay.v1',status='FAIL',
  compiler_calls=0,native_calls=0,guest_calls=0,default_runtime_adopted=False,full_linux_acceptance='HOLD')
 try:
  saved=Saved(report_path);report=saved.report
  verify_artifacts(saved.output,report['artifacts']);binding=source_binding()
  assert binding==report['source_binding']
  for name,row in report['sources'].items():
   snapshot=(saved.output/'source-inputs'/name).read_bytes()
   assert len(snapshot)==row['bytes'] and sha(snapshot)==row['sha256']
   assert (ROOT/name).read_bytes()==snapshot
  proofs=verify_native(saved);manifests=[]
  for row,shape in zip(report['fixtures'],MATRIX):
   manifest=strict_json(saved.load(row));manifest=remap(manifest,saved.old,saved.output)
   assert tuple(manifest[k] for k in ('block_size','inode_size','revision'))==shape
   assert manifest['created_monotonic_ns']>manifest['frozen_monotonic_ns']
   assert manifest['frozen_monotonic_ns']==max(report['native'][k]['frozen_monotonic_ns'] for k in ('original','candidate'))
   assert sha(Path(manifest['image']).read_bytes())==manifest['image_sha256']
   for row in manifest['files'].values():
    raw=Path(row['payload_path']).read_bytes();assert len(raw)==row['size'] and sha(raw)==row['sha256']
   manifests.append(manifest)
  assert len(report['fixtures'])==len(manifests)==len(MATRIX)
  observed=[];totals=exercise(saved,manifests,observed)
  assert observed==strict_json((saved.output/'observations.json').read_bytes())
  assert totals==report['totals'] and saved.cursor==len(saved.records)==report['paired_records']==totals['calls']
  assert [r for r in observed if 'label' in r]==[r['oracle'] for r in saved.records]
  guards=report['guard_reports']
  comparison=compare_guard_reports(guards['original'],guards['candidate'],saved.resolve)
  assert comparison==report['guard_comparison']
  for kind,guard in guards.items():
   assert guard['original_guard_code_reused'] is True and guard['only_guard_global_override']=='bind observer'
   assert guard['original_guard_source_sha256']==sha(inspect.getsource(original.guard_child).encode())
   records=strict_json(saved.load(guard['records']))
   for i,row in enumerate(records):
    assert row['index']==i and row['kind']==kind
    before={k:saved.load(v) for k,v in row['before'].items()}
    after={k:saved.load(v) for k,v in row['after'].items()}
    if i<6:assert row['result']>=1<<63 and after==before
    else:
     payload=Path(manifests[0]['files']['/tiny.txt']['payload_path']).read_bytes()[:16]
     assert row['result']==16 and after['output']==original.CANARY*32+payload
  assert report['actual_native_calls']==2*(totals['calls']+7)
  result.update(status='PASS',input=identity(report_path),source_binding=binding,stack=proofs,
   paired_records=saved.cursor,original_guard_cases_per_library=7,totals=totals,
   raw_artifacts_verified=len(report['artifacts']),original_oracle_reexecuted=True,
   full_guarded_bytes_compared=True,exact_original_candidate_returns_compared=True,
   static_decoder_calls=2,original_native_calls_recorded=report['actual_native_calls'])
 except Exception as error:
  result['error']=repr(error);raise
 finally:write_json(output/'report.json',result)
 print(json.dumps({k:result[k] for k in ('status','paired_records','native_calls','full_linux_acceptance')},sort_keys=True))
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--compiler-dir',type=Path);parser.add_argument('--output',type=Path)
 parser.add_argument('--replay',type=Path)
 parser.add_argument('--guard-child',nargs=4,metavar=('KIND','SHARED','IMAGE','REPORT'))
 args=parser.parse_args()
 if args.guard_child:
  guard_child(*args.guard_child);return
 assert args.output is not None
 if args.replay:replay(args.replay.resolve(),args.output.resolve())
 else:
  assert args.compiler_dir is not None
  acquire(args.output.resolve(),args.compiler_dir.resolve())
if __name__=='__main__':main()
