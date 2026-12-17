from pathlib import Path
import gzip,hashlib,json,os,sys,time,traceback
root=Path('/home/qian-qi/heptakernel-284970-build/work99-get')
sys.path[:0]=[str(root/'tools'),str(root/'tests')]
out=Path('/data/heptakernel-284970-build/tls99-independent-oracle-preflight01');out.mkdir(exist_ok=False)
tmp=out/'tmp';tmp.mkdir(mode=0o700);os.environ['TMPDIR']=str(tmp);os.environ['PYTHONDONTWRITEBYTECODE']='1'
os.environ.pop('LD_LIBRARY_PATH',None);os.environ['PATH']='/usr/sbin:/usr/bin:/sbin:/bin'
def ident(path):
 p=Path(path);b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def encode(v):
 if isinstance(v,(bytes,bytearray)):return dict(bytes=len(v),sha256=hashlib.sha256(v).hexdigest(),hex=bytes(v).hex())
 if isinstance(v,dict):return {str(k):encode(x) for k,x in v.items()}
 if isinstance(v,(list,tuple)):return [encode(x) for x in v]
 if isinstance(v,(set,frozenset)):return [encode(x) for x in sorted(v,key=repr)]
 if isinstance(v,Path):return str(v)
 if v is None or isinstance(v,(int,float,str,bool)):return v
 if type(v).__module__.startswith(('disk_init_','test_disk_init_')) and hasattr(v,'__dict__'):
  return dict(model_class=type(v).__module__+'.'+type(v).__name__,fields=encode(vars(v)))
 raise TypeError(type(v))
report=dict(schema='heptakernel.tls99-independent-oracle-preflight.v1',status='RUNNING',
 guest_executions=0,native_executions=0,full104_runtime_qualified=False,full_linux_acceptance='HOLD',
 baseline='actual94-loader-records-only',model_uses_native_claim_or_PTE_replies=False,programs={})
def save():(out/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
try:
 import disk_init_runtime_support as support
 import disk_init_tls_get_runtime_support as oracle
 import test_disk_init_tls_set_runtime as setters
 import disk_init_usercopy_runtime_support as copy_reference
 baseline=Path('/home/qian-qi/heptakernel-284970-build/verify94/runtime/revisions/20261217T045221Z-c7310729a190/build/report.json')
 assert ident(baseline)['sha256']=='161d5176e6c835b0b69a7f75f3cf145e1e704b974d2484544806d2f1face5719'
 b=json.loads(baseline.read_bytes());assert b['status']=='BUILT' and b['native_linked_object_count']==94
 symbols=b['physical_binding']['symbols']
 case=Path('/home/qian-qi/heptakernel-284970-build/verify94/target-artifacts/disk-init-runtime-guest/pc-a')
 assert json.loads((case/'report.json').read_bytes())['status']=='PASS'
 machine=json.loads((case/'machine.json').read_bytes())
 dumps={}
 for name in ('kernel-memory','low-memory','extra-metadata'):
  row=machine['dumps'][name];p=Path(row['file']['path']);assert ident(p)==row['file'];dumps[name]=p.read_bytes()
 assert hashlib.sha256(dumps['kernel-memory']).hexdigest()=='4ab0d1aebe952a81220fc9bd003aefc3839320a9ceb6153c279864d8a61f21ec'
 def get(name,size):
  offset=symbols[name]-symbols['__kernel_start'];data=dumps['kernel-memory'][offset:offset+size];assert len(data)==size;return data
 request,work=get('boot_request',32),get('boot_work',16384)
 loader=support.pmm_observer.parse_handoff(dumps['low-memory'],dumps['extra-metadata'],request,work,True)
 initial,claimed=support.pmm_observer.expected_user_memory(loader,symbols)
 sources={}
 for module in list(sys.modules.values()):
  name=getattr(module,'__file__',None)
  if name:
   p=Path(name).resolve()
   if p.is_file() and p.is_relative_to(root):sources[str(p.relative_to(root))]=ident(p)
 report.update(baseline_report=ident(baseline),baseline_case_report=ident(case/'report.json'),
  loader_dump_inputs={name:machine['dumps'][name]['file'] for name in dumps},source_inputs=sources,
  original_loader_request=encode(request),original_loader_work=encode(work))
 frozen=time.monotonic_ns();report['program_generation_freeze_monotonic_ns']=frozen;save()
 for family in ('get','set'):
  for variant in ('a','b'):
   target=out/(family+'-'+variant);target.mkdir()
   program=(oracle.user_program if family=='get' else setters.user_program)(target/'program',frozen,variant)
   fixture=support.make_disk(target/'disk',program,1024 if variant=='a' else 4096,frozen)
   if family=='get':
    expected=oracle.expected(fixture,initial,claimed,symbols['gs_descriptor'])
    rows=expected['rows'];assert len(rows)==35
    metrics=dict(calls=len(rows),get_syscalls=sum(r['is_get'] for r in rows),
     successful_gets=sum(r['is_get'] and r['result']==0 for r in rows),
     refused_gets=sum(r['is_get'] and r['signed_result']==-14 for r in rows),
     successful_sets=sum(r['is_set'] and r['result']==0 for r in rows),
     copied_bytes=sum(8 for r in rows if r['is_get'] and r['result']==0),
     partial_prefix_refusals=sum(r['is_get'] and r['copied']==7 and r['signed_result']==-14 for r in rows),
     segment_reads=expected['segment_reads'])
    assert (metrics['get_syscalls'],metrics['successful_sets'])==((24,7) if variant=='a' else (15,4))
   else:
    expected=setters.prediction(fixture,symbols['gs_descriptor']);rows=expected['calls'];assert len(rows)==34
    tls=oracle.TLS(symbols['gs_descriptor'])
    for call,row in zip(program['plan'],rows,strict=True):
     tls.enter(call)
     if call['nr']&0xffffffff==158:tls.request(call)
     assert hashlib.sha256(tls.root).hexdigest()==row['tls_root_sha256']
    assert bytes(tls.root)==expected['root']
    memory=copy_reference.Memory(initial,claimed,program)
    gets=[c for c in program['plan'] if c['nr']&0xffffffff==158 and c['rdi']&0xffffffff in (4099,4100)]
    for call in gets:
     n,p,segments=memory.copy_plan(1,call['rsi'],8);assert n==8 and len(p)==192
    expected['independent_GET_plan']=p
    metrics=dict(calls=len(rows),successful_gets=expected['successful_gets'],successful_sets=expected['successful_sets'],
     invalid_sets=expected['invalid_sets'],delegated=expected['delegated'],segment_reads=expected['segment_reads'],
     all34_complete1024byte_roots_match_second_model=True)
    assert (metrics['successful_gets'],metrics['successful_sets'],metrics['invalid_sets'],metrics['delegated'])==(2,20,5,7)
   data=json.dumps(encode(expected),sort_keys=True,separators=(',',':')).encode()
   (target/'expected.json.gz').write_bytes(gzip.compress(data,mtime=0))
   report['programs'][family+'-'+variant]=dict(program=program,fixture=fixture,
    predictions=ident(target/'expected.json.gz'),prediction_raw_sha256=hashlib.sha256(data).hexdigest(),
    prediction_raw_bytes=len(data),metrics=metrics)
   save()
 for row in sources.values():assert ident(row['path'])==row
 assert ident(baseline)==report['baseline_report']
 report.update(status='PASS',all_sources_reread=True,full_root_and_memory_predictions_retained=True)
except BaseException as error:
 report.update(status='FAIL',error=repr(error));traceback.print_exc();raise
finally:
 save();print(json.dumps(dict(status=report['status'],error=report.get('error'),
  metrics={k:v['metrics'] for k,v in report['programs'].items()},report=ident(out/'report.json'))))
