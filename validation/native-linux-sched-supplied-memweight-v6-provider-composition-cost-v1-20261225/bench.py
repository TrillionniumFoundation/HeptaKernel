"""Original anonymous supplied-byte numeric checked caller; four-arm balanced host cost, no kernel."""
import argparse,ast,ctypes as C,hashlib,json,os,pathlib,statistics,struct,subprocess,sys,time
P=pathlib.Path
sha=lambda b:hashlib.sha256(b).hexdigest()
def ident(b):return dict(bytes=len(b),sha256=sha(b))
def blob(b):return hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()
def run(*x,**kw):
 z=subprocess.run(list(map(str,x)),capture_output=True,timeout=180,**kw);assert z.returncode==0,(str(x[0]),z.stderr[-500:]);return z.stdout
def floor(root):
 v=os.statvfs(root);assert v.f_bavail*v.f_frsize>=int(5.3*(1<<30)) and v.f_favail>=70000;return dict(bytes=v.f_bavail*v.f_frsize,inodes=v.f_favail)
def setup(repo):
 sys.path.insert(0,str(repo/'tests'))
 from test_linux_sched_supplied_memweight_v1_native import rows,byte,native
 return rows,byte,native
class Row(C.Structure):_fields_=[('p',C.c_void_p),('n',C.c_size_t),('want',C.c_uint64)]
def worker(a):
 rows,byte,native=setup(a.original/'repo');keep=[];rr=[];total=0;trans=hashlib.sha256()
 for n,o,m,s in rows():
  d=bytes(byte(n,i,m,s) for i in range(n));v=sum(x.bit_count() for x in d);x=C.create_string_buffer(b'\x91'*(8+o)+d+b'\xf5'*16);keep.append((x,sha(bytes(x))));rr.append(Row(C.addressof(x)+8+o,n,v));total+=v;trans.update(struct.pack('<I',v))
 assert len(rr)==6881 and trans.hexdigest()==a.transcript
 assert sha(a.bench.read_bytes())==a.bench_sha
 arr=(Row*len(rr))(*rr);lib=C.CDLL(str(a.bench))
 if a.arm=='C':f=lib.original_value
 else:
  assert sha(a.image.read_bytes())==a.image_sha;f=native(C.CDLL(str(a.image)))
 bf=lib.bench;bf.argtypes=[C.c_void_p,C.POINTER(Row),C.c_size_t];bf.restype=C.c_uint64;ptr=C.cast(f,C.c_void_p);ts=[]
 for _ in range(3):
  t=time.perf_counter_ns();v=bf(ptr,arr,len(arr));ts.append((time.perf_counter_ns()-t)/len(arr));assert v==total
 assert all(sha(bytes(x))==w for x,w in keep)
 print(json.dumps(dict(arm=a.arm,first_ns_per_call=ts[0],hot_ns_per_call=ts[1:],median_hot_ns_per_call=statistics.median(ts[1:]),checked_calls=3*len(rr),rows=len(rr),transcript_sha256=trans.hexdigest(),total=total,all_input_bytes_unchanged=True)))
def main(a):
 r=a.composition;old=a.original;repo=old/'repo';b=a.output;remote=a.remote;resource=a.resource_root
 assert not b.exists();b.mkdir(parents=True);before=floor(resource)
 manifest=(old/'manifest.json').read_bytes();assert sha(manifest)=='b053e7918350c26fa400d135815635c0b93476b501669f368be423836c4d15f4'
 for x in json.loads(manifest):
  d=(old/x['folder']/x['path']).read_bytes();assert (len(d),sha(d),blob(d))==(x['bytes'],x['sha256'],x['blob'])
 e=remote/'validation/native-linux-sched-supplied-memweight-v6-provider-composition-v1-20261225/receipt.json';assert sha(e.read_bytes())=='b29cba4856768c309e883c764013123ec8f7f90e881a8ecdc20294f0925320d0';rec=json.loads(e.read_bytes())
 source={'orig':(repo/'src/linux_sched_supplied_memweight_v1.hepta').read_bytes(),'packed':(repo/'src/linux_sched_supplied_memweight_tail_packed_v2.hepta').read_bytes(),'canon':(old/'bundle/src/linux_hweight_values_v1.hepta').read_bytes(),'nibble':(r/'provider/src/linux_hweight_nibble8_v4.hepta').read_bytes(),'v6':(remote/'src/linux_hweight_final_mask_elided_v6.hepta').read_bytes()}
 assert all(sha(x)==rec['source_sha256'][k] for k,x in source.items());assert sha((repo/'tests/linux_sched_supplied_xxh64_stack_decoder_v1.py').read_bytes())=='0277c9bba4fffc7257069921211fd0513e80c0ef6567e6ac4a52a672f7ca7499'
 setup(repo)
 from test_linux_sched_supplied_crc64_stack_v1 import names_count
 from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
 prior=(r/'original-verifier.py').read_bytes();assert sha(prior)=='b3a7222871b1704b64294d3439ac722cda3e64ce7988da946aa0f416783ab70d'
 tree=ast.parse(prior.decode());assign=next(x for x in tree.body if isinstance(x,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='HARNESS' for t in x.targets));harness=ast.literal_eval(assign.value)
 oldbench=a.historical_bench.read_bytes()
 reports={};pre=[];benches={}
 for cold in ('a','b'):
  floor(resource);d=r/('build-'+cold);sp=(d/'semantic.json').read_bytes();st=(d/'all-static.json').read_bytes();assert ident(sp)=={k:rec['semantic'][k] for k in ('bytes','sha256')} and ident(st)=={k:rec['all_static'][k] for k in ('bytes','sha256')}
  q=json.loads(sp);full=json.loads(st);assert full['status']=='PASS' and full['strict_first'] and full['actual_invocations']==0 and all(x['strict']['strict_pass'] for x in full['source_mutant_graphs']+full['wrong_provider_graphs'])
  assert len(q['graphs'])==6 and len(q['guards'])==12 and q['full_transcript_sha256']==rec['transcript_sha256'];reports[cold]=q
  for tag,xs in q['graphs'].items():
   c,p=tag.split('-');ns,ncount=names_count([source[c],source[p]])
   for order,x in enumerate(xs):
    so=d/(tag+'-'+str(order)+'.so');assert x['strict_pass'] and sha(so.read_bytes())==x['library_sha256'];static=analyze(so,ncount,ns);assert static==x['static'] and len(static['entries'])==5 and all(v['old_16KiB_engineering_bound_pass'] for v in static['entries'].values())
    # The exact original native guard consumer is reexecuted before any timing.
    guard_record=next(z for z in q['guards'] if z['graph']==tag and z['order']==order);gexe=d/('guard-'+tag+'-'+str(order));assert sha(gexe.read_bytes())==guard_record['consumer_sha256']
    g=json.loads(run(gexe));assert g==guard_record['guard'];pre.append(dict(cold=cold,graph=tag,order=order,library_sha256=x['library_sha256'],strict=static,guard=g,consumer_sha256=guard_record['consumer_sha256']))
  prefix=(d/'original.c').read_text().split('struct row {unsigned n,off,mode,seed;};',1)[0];bc=(prefix+harness).encode();assert bc==oldbench
  src=b/('bench-'+cold+'.c');src.write_bytes(bc);so=b/('bench-'+cold+'.so');run('gcc','-m64','-O2','-fno-builtin','-fno-strict-aliasing','-fPIC','-shared',src,'-o',so);benches[cold]=dict(path=so,source=ident(bc),library=ident(so.read_bytes()))
 assert len(pre)==24
 (b/'preflight.json').write_text(json.dumps(dict(status='PASS',all_complete_five_exports_strict=True,all_original_guards_pass=True,graphs=pre,timed_calls=0),sort_keys=True,indent=2)+'\n')
 # Four-arm Williams design: balanced position and ordered transitions; opposite sequence per cold/order.
 arms=('canon','nibble','v6','C');design=[(0,1,3,2),(1,2,0,3),(2,3,1,0),(3,0,2,1)]
 aff=sorted(os.sched_getaffinity(0));os.sched_setaffinity(0,{aff[0]});groups=[];obs=[]
 try:
  for cold in ('a','b'):
   d=r/('build-'+cold);q=reports[cold]
   for order in (0,1):
    for caller in ('orig','packed'):
     floor(resource);rr=[]
     design2=design if (cold=='a')==(order==0) else [tuple(reversed(x)) for x in reversed(design)]
     for seq,ix in enumerate(design2):
      for pos,k in enumerate(ix):
       arm=arms[k];tag=caller+'-'+arm;path=d/(tag+'-'+str(order)+'.so') if arm!='C' else benches[cold]['path'];imgsha=q['graphs'][tag][order]['library_sha256'] if arm!='C' else benches[cold]['library']['sha256']
       z=json.loads(run(sys.executable,__file__,'--worker','--original',old,'--arm',arm,'--image',path,'--image-sha',imgsha,'--bench',benches[cold]['path'],'--bench-sha',benches[cold]['library']['sha256'],'--transcript',rec['transcript_sha256'],env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'}))
       assert z['checked_calls']==20643 and z['all_input_bytes_unchanged'];rr.append(dict(cold=cold,order=order,caller=caller,sequence=seq,position=pos,**z))
     assert len({(z['total'],z['transcript_sha256']) for z in rr})==1
     med={k:{'first':statistics.median(z['first_ns_per_call'] for z in rr if z['arm']==k),'hot':statistics.median(z['median_hot_ns_per_call'] for z in rr if z['arm']==k)} for k in arms}
     groups.append(dict(cold=cold,order=order,caller=caller,medians_ns=med,v6_over={k:med['v6']['hot']/med[k]['hot'] for k in arms if k!='v6'}));obs.extend(rr)
 finally:os.sched_setaffinity(0,aff)
 summary=dict(status='PASS_MATCHED_ORDINARY_COST_NO_ADOPTION',fixed_commit='0f6e78a043c136e11e1a148b469322257fd9bfaf',composition_receipt=ident(e.read_bytes()),actual_complete_graphs_preflighted=24,exports_each=5,actual_guard_calls=sum(x['guard']['actual_calls'] for x in pre),actual_stack_faults=sum(x['guard']['stack_guard_faults'] for x in pre),actual_input_faults=sum(x['guard']['input_guard_faults'] for x in pre),actual_readonly_write_faults=sum(x['guard']['read_only_input_write_faults'] for x in pre),input_rows=6881,transcript_sha256=rec['transcript_sha256'],cpu_pinned=aff[0],original_checked_caller=ident(oldbench),bench_libraries={k:v['library'] for k,v in benches.items()},balanced_fresh_worker_observations=len(obs),actual_checked_cost_calls=sum(z['checked_calls'] for z in obs),groups=groups,observations=obs,resource_before=before,resource_after=floor(resource),scope='Only exact existing caller-owned anonymous copied bytes, no actual system/bitmap/memory/device/kernel; guard before timing; fresh process first sweep after prepared inputs, not hardware cold flush; original C same checked caller. Cost neither adoption nor cross-CPU or kernel timing.',caller_changed=False,default_changed=False,actual_kernel_replacements=0)
 (b/'cost.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':summary['status'],'groups':groups,'checked_calls':summary['actual_checked_cost_calls']},indent=2))
p=argparse.ArgumentParser();p.add_argument('--worker',action='store_true')
for n in ('original','composition','remote','resource-root','historical-bench','output','image','bench'):p.add_argument('--'+n,type=P)
for n in ('arm','image-sha','bench-sha','transcript'):p.add_argument('--'+n)
a=p.parse_args();worker(a) if a.worker else main(a)
